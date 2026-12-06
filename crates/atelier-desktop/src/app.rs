use crate::views;
use atelier_host_core::{
    AppPaths, HostConfig, HostEngine, HostMetricsSnapshot, SearchHit, TaskCenter, TaskStatus,
};
use atelier_modman::{
    InstalledModuleRecord, ModuleManager, RegistryManifest, builtin_preview_registry,
};
use atelier_protocol::CatalogKind;
use atelier_vault::{SecretMetadata, SecretScope, SecretValue, VaultManager};
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{
    ActiveTheme as _, Sizable as _, StyledExt as _, Theme, ThemeMode, h_flex, v_flex,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

actions!(atelier, [ToggleCommandPalette, CloseOverlay]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainSection {
    Launcher,
    KnowledgeSlot,
    SshSlot,
    Rdp,
    DevTools,
    ModuleStore,
    Settings,
}

impl MainSection {
    pub const RAIL_ITEMS: &'static [(Self, &'static str, &'static str)] = &[
        (Self::Launcher, "总启动台", "HOME"),
        (Self::KnowledgeSlot, "知识聚合", "NOTE"),
        (Self::SshSlot, "SSH 终端", "SSH"),
        (Self::Rdp, "RDP 桌面", "RDP"),
        (Self::DevTools, "开发微工具", "TOOL"),
        (Self::ModuleStore, "模块市场", "MOD"),
        (Self::Settings, "安全与系统", "SYS"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    Vault,
    RemoteAi,
    Network,
    Diagnostics,
}

impl SettingsTab {
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::Vault, "Vault 凭据库"),
        (Self::RemoteAi, "远程 AI 网关"),
        (Self::Network, "网络与代理分流"),
        (Self::Diagnostics, "进程诊断与任务中心"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevToolKind {
    Json,
    Timestamp,
    Jwt,
    Base64,
    Uuid,
}

impl DevToolKind {
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::Json, "JSON 格式化"),
        (Self::Timestamp, "时间戳互转"),
        (Self::Jwt, "JWT 解码"),
        (Self::Base64, "Base64"),
        (Self::Uuid, "UUID 生成"),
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

    // Navigation & overlays
    pub focus_handle: FocusHandle,
    pub active_section: MainSection,
    pub active_settings_tab: SettingsTab,
    pub active_project_id: Option<String>,
    pub palette_open: bool,

    // Launcher / Palette search state
    pub search_input: Entity<InputState>,
    pub search_query: String,
    pub last_query: String,
    pub last_catalog_len: usize,
    pub last_project_filter: Option<String>,
    pub cached_hits: Vec<SearchHit>,
    pub last_search_dur: Duration,
    pub status_banner: String,

    // Dev Micro-Tools state
    pub active_devtool: DevToolKind,
    pub devtool_input: Entity<InputState>,
    pub devtool_output: String,

    // Vault UI inputs
    pub vault_pass_input: Entity<InputState>,
    pub secret_label_input: Entity<InputState>,
    pub secret_val_input: Entity<InputState>,
    pub secret_scope_selected: SecretScope,

    // Network tester input
    pub proxy_input: Entity<InputState>,
    pub no_proxy_test_input: Entity<InputState>,
    pub no_proxy_test_result: String,

    // Module Store mirror input
    pub mirror_input: Entity<InputState>,

    // Track C: Formal Knowledge Hub & SSH Terminal view states
    pub knowledge: views::knowledge::KnowledgeViewState,
    pub ssh: views::ssh::SshViewState,
    pub pending_db_sql: Option<(String, String)>,

    // Real interactive RDP Desktop workspace (`mod-rdp`)
    pub rdp: views::rdp::RdpWorkspaceState,

    _subscriptions: Vec<Subscription>,
    last_idle_check: Instant,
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
        let vault_mgr = VaultManager::new(
            &paths.vault_path,
            Duration::from_secs(config.vault_idle_lock_mins * 60),
        );
        let vault_exists = vault_mgr.exists_on_disk();
        let vault = Arc::new(Mutex::new(vault_mgr));

        let modman_mgr = ModuleManager::open(&paths.modules_dir, config.modman.clone())
            .expect("initialize module manager");
        let installed_modules = modman_mgr.installed_modules();

        let tasks = TaskCenter::default();
        let boot_task = tasks.push_task(
            "atelier-host",
            "微内核初始化完成",
            format!("数据目录: {}", paths.data_dir.display()),
        );
        tasks.update_task(&boot_task, TaskStatus::Completed, None);

        let search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("全局搜索：/ 知识与手册  @ SSH/RDP 主机  # 数据库  > 应用")
        });
        let devtool_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .default_value(r#"{"workbench":"Atelier","arch":"microkernel","platforms":["macOS","Windows"]}"#)
                .placeholder("粘贴 JSON / 时间戳 / JWT / Base64 内容...")
        });
        let vault_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(if vault_exists {
                    "输入 Vault 主口令解锁..."
                } else {
                    "首次使用：设置新的 Vault 主口令..."
                })
        });
        let secret_label_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("凭据名称（如 生产 4A 私钥 / OpenAI Key）")
        });
        let secret_val_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("敏感内容（经 ChaCha20-Poly1305 加密落盘）")
        });
        let proxy_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(
                "全局代理（可选），例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7891",
            );
            if let Some(p) = &config.network.proxy_url {
                s = s.default_value(p.clone());
            }
            s
        });
        let no_proxy_test_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("ugate.corp.internal")
                .placeholder("输入域名或内网 IP 测试是否直连...")
        });
        let mirror_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder("可选 GitHub Release 加速镜像前缀（留空直连 GitHub Public Releases）");
            if let Some(m) = &config.modman.mirror_prefix {
                s = s.default_value(m.clone());
            }
            s
        });

        let sub_search = cx.subscribe(&search_input, |this, input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.search_query = input.read(cx).value().to_string();
                cx.notify();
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
                    if app.active_section == MainSection::SshSlot && app.ssh.has_alive_sessions() {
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

        let knowledge = views::knowledge::KnowledgeViewState::new(&paths, window, cx);
        let ssh = views::ssh::SshViewState::new(&paths, window, cx);
        let rdp = views::rdp::RdpWorkspaceState::new(&paths.data_dir, window, cx);

        let default_json_out = atelier_host_core::devtools::format_json(
            r#"{"workbench":"Atelier","arch":"microkernel","platforms":["macOS","Windows"]}"#,
            true,
        )
        .unwrap_or_default();

        Self {
            engine,
            wake_notify,
            paths,
            config,
            tasks,
            vault,
            vault_locked: true,
            vault_secrets: Vec::new(),
            vault_status_msg: if vault_exists {
                "Vault 已锁定（本地知识库读写与本机全文搜索仍可离线使用）".into()
            } else {
                "Vault 尚未初始化：请设置主口令或使用系统 Keyring 一键初始化".into()
            },
            registry: builtin_preview_registry(),
            installed_modules,
            store_status_msg: format!(
                "当前平台目标: {} · 官方清单预览已加载（{} 个模块）",
                atelier_modman::current_target_triple(),
                10
            ),
            focus_handle: cx.focus_handle(),
            active_section: MainSection::Launcher,
            active_settings_tab: SettingsTab::Vault,
            active_project_id: None,
            palette_open: false,
            search_input,
            search_query: String::new(),
            last_query: String::from("\u{0}"),
            last_catalog_len: 0,
            last_project_filter: None,
            cached_hits: Vec::new(),
            last_search_dur: Duration::ZERO,
            status_banner:
                "欢迎来到 Atelier 微内核工作台 · 按 Ctrl+Shift+K (macOS Cmd+K) 随时唤起全局命令面板"
                    .into(),
            active_devtool: DevToolKind::Json,
            devtool_input,
            devtool_output: default_json_out,
            vault_pass_input,
            secret_label_input,
            secret_val_input,
            secret_scope_selected: SecretScope::Ssh,
            proxy_input,
            no_proxy_test_input,
            no_proxy_test_result: "ugate.corp.internal -> 命中 NO_PROXY 规则，走内网直连".into(),
            mirror_input,
            knowledge,
            ssh,
            pending_db_sql: None,
            rdp,
            _subscriptions: vec![sub_search],
            last_idle_check: Instant::now(),
        }
    }

    pub fn save_config(&self) {
        let _ = self.config.save(&self.paths.config_path);
    }

    pub fn refresh_search_if_needed(&mut self, catalog_count: usize) {
        if self.search_query != self.last_query
            || catalog_count != self.last_catalog_len
            || self.active_project_id != self.last_project_filter
        {
            let (mut hits, dur) = self.engine.query_catalog(&self.search_query, 160);
            if let Some(pid) = &self.active_project_id {
                hits.retain(|h| h.entry.project_id.as_deref() == Some(pid.as_str()));
            }
            self.cached_hits = hits;
            self.last_search_dur = dur;
            self.last_query = self.search_query.clone();
            self.last_catalog_len = catalog_count;
            self.last_project_filter = self.active_project_id.clone();
        }
    }

    pub fn sync_vault_state(&mut self) {
        if let Ok(mut v) = self.vault.lock() {
            v.check_idle_lock();
            self.vault_locked = v.is_locked();
            if self.vault_locked {
                self.vault_secrets.clear();
            } else if let Ok(list) = v.list_metadata() {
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
                self.vault_status_msg =
                    "Vault 已解锁（ChaCha20-Poly1305 AEAD + 最小权限 Scope 已激活）".into();
                self.vault_pass_input.update(cx, |i, cx| {
                    i.set_value(String::new(), window, cx);
                });
                self.sync_vault_state();
            }
            Err(e) => {
                self.vault_status_msg = format!("解锁失败: {e}");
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
                self.vault_status_msg =
                    "已通过系统原生 Keyring (Keychain / Credential Manager) 解锁 Vault".into();
                self.sync_vault_state();
            }
            Err(e) => {
                self.vault_status_msg = format!("OS Keyring 解锁失败（可改用主口令）: {e}");
            }
        }
        cx.notify();
    }

    pub fn lock_vault_now(&mut self, cx: &mut Context<Self>) {
        if let Ok(mut v) = self.vault.lock() {
            v.lock();
        }
        self.vault_status_msg = "Vault 已立即锁定并擦除内存主密钥".into();
        self.sync_vault_state();
        cx.notify();
    }

    pub fn add_vault_secret(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let label = self.secret_label_input.read(cx).value().trim().to_owned();
        let val = self.secret_val_input.read(cx).value().to_string();
        if label.is_empty() || val.is_empty() {
            self.vault_status_msg = "请填写凭据名称与敏感内容".into();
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
                self.vault_status_msg = format!(
                    "已安全加密存入 Vault: {} [id={}, scope={}]",
                    meta.label,
                    meta.id,
                    meta.scope.label()
                );
                self.secret_label_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.secret_val_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.sync_vault_state();
            }
            Err(e) => {
                self.vault_status_msg = format!("保存失败: {e}");
            }
        }
        cx.notify();
    }

    pub fn delete_vault_secret(&mut self, id: &str, cx: &mut Context<Self>) {
        if let Ok(mut v) = self.vault.lock() {
            match v.delete_secret(id) {
                Ok(()) => self.vault_status_msg = format!("已删除凭据 {id}"),
                Err(e) => self.vault_status_msg = format!("删除失败: {e}"),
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
        self.active_section = MainSection::SshSlot;
        self.ssh.ensure_default_local_session();
        self.ssh.fill_compose_bar(rendered_cmd, title, window, cx);
        self.status_banner = format!(
            "知识库 Runbook 联动 -> SSH Compose Bar：「{title}」（已填入草稿，绝不静默执行）"
        );
        cx.notify();
    }

    /// Cross-module Runbook dispatch: Knowledge Hub -> Database Studio (stages SQL + clipboard).
    pub fn dispatch_runbook_to_db(
        &mut self,
        rendered_sql: &str,
        title: &str,
        cx: &mut Context<Self>,
    ) {
        self.pending_db_sql = Some((title.to_string(), rendered_sql.to_string()));
        cx.write_to_clipboard(ClipboardItem::new_string(rendered_sql.to_string()));
        self.status_banner = format!(
            "知识库 SQL Runbook「{title}」已复制到剪贴板并暂存待数据库工作台 (Track D) 打开"
        );
        self.knowledge.status_msg = format!(
            "SQL Runbook「{title}」已暂存并复制到剪贴板（长度 {} 字符）",
            rendered_sql.len()
        );
        cx.notify();
    }

    pub fn activate_catalog_hit(
        &mut self,
        title: &str,
        kind: CatalogKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.palette_open = false;
        self.status_banner = format!("Action Broker 路由 -> [{:?}] {title}", kind);
        match kind {
            CatalogKind::Knowledge | CatalogKind::Runbook => {
                self.active_section = MainSection::KnowledgeSlot;
                self.knowledge
                    .select_document_by_title_or_id(title, window, cx);
            }
            CatalogKind::SshHost => {
                self.active_section = MainSection::SshSlot;
                self.ssh.select_host_by_title(title);
            }
            CatalogKind::RdpHost => {
                self.active_section = MainSection::Rdp;
            }
            CatalogKind::Database => {
                self.active_section = MainSection::ModuleStore;
            }
            _ => {}
        }
        cx.notify();
    }

    pub fn apply_workspace_preset(&mut self, preset_id: &str, cx: &mut Context<Self>) {
        if let Some(p) = self
            .config
            .presets
            .iter()
            .find(|p| p.id == preset_id)
            .cloned()
        {
            self.config.active_preset_id = p.id;
            self.active_project_id = p.active_project_id;
            self.active_section = match p.active_section.as_str() {
                "knowledge" => MainSection::KnowledgeSlot,
                "ssh" => MainSection::SshSlot,
                "rdp" => MainSection::Rdp,
                "devtools" => MainSection::DevTools,
                "store" => MainSection::ModuleStore,
                "settings" => MainSection::Settings,
                _ => MainSection::Launcher,
            };
            self.status_banner = format!("已切换工作区场景预设：{}", p.name);
            self.save_config();
            cx.notify();
        }
    }

    pub fn run_devtool_action(&mut self, secondary: bool, cx: &mut Context<Self>) {
        let input = self.devtool_input.read(cx).value().to_string();
        let res = match self.active_devtool {
            DevToolKind::Json => atelier_host_core::devtools::format_json(&input, !secondary),
            DevToolKind::Timestamp => atelier_host_core::devtools::convert_timestamp(&input),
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
        };
        self.devtool_output = match res {
            Ok(ok) => ok,
            Err(err) => format!("错误: {err}"),
        };
        cx.notify();
    }

    pub fn trigger_remote_registry_refresh(&mut self, cx: &mut Context<Self>) {
        let mirror = self.mirror_input.read(cx).value().trim().to_owned();
        self.config.modman.mirror_prefix = if mirror.is_empty() {
            None
        } else {
            Some(mirror)
        };
        self.save_config();

        let task_id = self.tasks.push_task(
            "atelier-modman",
            "拉取 GitHub Releases 模块清单",
            self.config.modman.registry_url.clone(),
        );
        self.tasks
            .update_task(&task_id, TaskStatus::Running { percent: 25 }, None);
        self.store_status_msg = "正在拉取远程 registry.json ...".into();
        cx.notify();

        let modman_cfg = self.config.modman.clone();
        let modules_dir = self.paths.modules_dir.clone();
        let tasks = self.tasks.clone();
        let wake = self.wake_notify.clone();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("modman fetch rt");
            let outcome = rt.block_on(async move {
                let mgr = ModuleManager::open(&modules_dir, modman_cfg)?;
                mgr.fetch_registry().await
            });
            match outcome {
                Ok(reg) => {
                    tasks.update_task(
                        &task_id,
                        TaskStatus::Completed,
                        Some(format!("远程清单拉取成功，共 {} 个模块", reg.modules.len())),
                    );
                }
                Err(e) => {
                    tasks.update_task(
                        &task_id,
                        TaskStatus::Failed(format!(
                            "远程未发布或网络受限（继续使用本地预览清单）: {e}"
                        )),
                        None,
                    );
                }
            }
            wake.notify_waiters();
        });
    }

    fn render_top_bar(&self, m: &HostMetricsSnapshot, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.secondary;
        let border = theme.border;
        let dark = self.config.dark_mode;
        let active_tasks = self.tasks.active_count();
        let palette_hint = if cfg!(target_os = "macos") {
            "全局命令面板 (Cmd+K)"
        } else {
            "全局命令面板 (Ctrl+Shift+K)"
        };

        let mut presets_row = h_flex().gap_1().items_center();
        for p in &self.config.presets {
            let pid = p.id.clone();
            let active = self.config.active_preset_id == p.id;
            let mut b = Button::new(SharedString::from(format!("preset-{}", p.id)))
                .xsmall()
                .label(p.name.clone())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.apply_workspace_preset(&pid, cx);
                }));
            b = if active { b.primary() } else { b.ghost() };
            presets_row = presets_row.child(b);
        }

        h_flex()
            .w_full()
            .px_4()
            .py_2()
            .gap_3()
            .items_center()
            .bg(bg)
            .border_b_1()
            .border_color(border)
            .child(div().text_sm().font_bold().child("Atelier"))
            .child(views::pill("v0.1 · GPUI 微内核", rgb(0x2563EB)))
            .child(presets_row)
            .child(div().flex_1())
            .child(
                Button::new("open-palette")
                    .outline()
                    .small()
                    .label(palette_hint)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.palette_open = !this.palette_open;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("task-capsule")
                    .ghost()
                    .small()
                    .label(if active_tasks > 0 {
                        format!("任务中心 ({active_tasks} 运行中)")
                    } else {
                        format!("任务中心 ({})", self.tasks.snapshot().len())
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.active_section = MainSection::Settings;
                        this.active_settings_tab = SettingsTab::Diagnostics;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("vault-pill")
                    .small()
                    .label(if self.vault_locked {
                        "Vault 已锁定"
                    } else {
                        "Vault 已解锁"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.active_section = MainSection::Settings;
                        this.active_settings_tab = SettingsTab::Vault;
                        cx.notify();
                    })),
            )
            .child(views::pill(
                format!("RSS {:.1} MB", m.host_rss_mb),
                rgb(0x334155),
            ))
            .child(
                Button::new("theme-toggle")
                    .outline()
                    .small()
                    .label(if dark { "浅色" } else { "深色" })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.config.dark_mode = !this.config.dark_mode;
                        let mode = if this.config.dark_mode {
                            ThemeMode::Dark
                        } else {
                            ThemeMode::Light
                        };
                        Theme::change(mode, Some(window), cx);
                        this.save_config();
                        cx.notify();
                    })),
            )
    }

    fn render_activity_rail(
        &self,
        m: &HostMetricsSnapshot,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.secondary;
        let border = theme.border;
        let muted = theme.muted_foreground;

        let mut rail = v_flex()
            .w(px(196.0))
            .h_full()
            .p_3()
            .gap_2()
            .bg(bg)
            .border_r_1()
            .border_color(border);

        for &(sec, label, code) in MainSection::RAIL_ITEMS {
            let active = self.active_section == sec;
            let mut btn = Button::new(SharedString::from(format!("rail-{sec:?}")))
                .w_full()
                .small()
                .label(format!("[{code}]  {label}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.active_section = sec;
                    cx.notify();
                }));
            btn = if active { btn.primary() } else { btn.ghost() };
            rail = rail.child(btn);
        }

        rail.child(div().flex_1()).child(
            v_flex()
                .p_2()
                .gap_1()
                .rounded_md()
                .border_1()
                .border_color(border)
                .child(div().text_xs().text_color(muted).child("活跃微内核链路"))
                .child(div().text_xs().truncate().child(m.mode.label()))
                .child(div().text_xs().text_color(muted).child(format!(
                    "IPC {:.2} ms · 索引 {}",
                    m.ipc_rtt_us as f64 / 1000.0,
                    m.catalog_count
                ))),
        )
    }

    fn render_command_palette_overlay(
        &self,
        m: &HostMetricsSnapshot,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.background;
        let border = theme.border;
        let muted = theme.muted_foreground;
        let top_hits: Vec<SearchHit> = self.cached_hits.iter().take(12).cloned().collect();

        let mut rows = v_flex().w_full().gap_1();
        for (i, hit) in top_hits.into_iter().enumerate() {
            let title = hit.entry.title.clone();
            let sub = hit.entry.subtitle.clone();
            let kind = hit.entry.kind;
            let badge = kind.badge();
            let title_act = title.clone();
            rows = rows.child(
                h_flex()
                    .id(("pal-row", i))
                    .w_full()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .items_center()
                    .rounded_sm()
                    .border_b_1()
                    .border_color(border)
                    .child(views::pill(badge, views::env_color(hit.entry.env)))
                    .child(
                        v_flex()
                            .flex_1()
                            .overflow_hidden()
                            .child(div().text_sm().truncate().child(title))
                            .child(div().text_xs().text_color(muted).truncate().child(sub)),
                    )
                    .child(
                        Button::new(("pal-open", i))
                            .xsmall()
                            .ghost()
                            .label("跳转")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.activate_catalog_hit(&title_act, kind, window, cx);
                            })),
                    ),
            );
        }

        div()
            .absolute()
            .inset_0()
            .bg(hsla(0.0, 0.0, 0.0, 0.55))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(72.0))
            .child(
                v_flex()
                    .w(px(720.0))
                    .max_h(px(540.0))
                    .p_4()
                    .gap_3()
                    .rounded_lg()
                    .bg(bg)
                    .border_1()
                    .border_color(border)
                    .shadow_lg()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .child("Atelier 全局命令面板"),
                            )
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(views::pill(
                                        format!(
                                            "{:.2} ms / {} 条",
                                            self.last_search_dur.as_secs_f64() * 1000.0,
                                            m.catalog_count
                                        ),
                                        rgb(0x15803D),
                                    ))
                                    .child(
                                        Button::new("close-pal")
                                            .xsmall()
                                            .ghost()
                                            .label("ESC 关闭")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.palette_open = false;
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    )
                    .child(Input::new(&self.search_input).cleanable(true))
                    .child(div().flex_1().overflow_hidden().child(rows)),
            )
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
        }
        self.rdp.prune_closed_sessions();

        self.knowledge.drain_async_events(window, cx);
        self.ssh.drain_async_events(window, cx);
        if self.active_section == MainSection::SshSlot {
            self.ssh.ensure_default_local_session();
        }

        let metrics = self.engine.metrics();
        self.refresh_search_if_needed(metrics.catalog_count);

        let content: AnyElement = match self.active_section {
            MainSection::Launcher => views::launcher::render_launcher(self, &metrics, cx),
            MainSection::KnowledgeSlot => views::knowledge::render_knowledge(self, cx),
            MainSection::SshSlot => views::ssh::render_ssh(self, cx),
            MainSection::Rdp => views::rdp::render_rdp(self, cx),
            MainSection::DevTools => views::devtools::render_devtools(self, cx),
            MainSection::ModuleStore => views::store::render_module_store(self, cx),
            MainSection::Settings => views::settings::render_settings(self, &metrics, cx),
        };

        let mut root = div()
            .relative()
            .size_full()
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &ToggleCommandPalette, _, cx| {
                this.palette_open = !this.palette_open;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &CloseOverlay, _, cx| {
                if this.palette_open {
                    this.palette_open = false;
                    cx.notify();
                }
            }))
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(
                v_flex()
                    .size_full()
                    .child(self.render_top_bar(&metrics, cx))
                    .child(
                        h_flex()
                            .flex_1()
                            .w_full()
                            .overflow_hidden()
                            .child(self.render_activity_rail(&metrics, cx))
                            .child(div().flex_1().h_full().overflow_hidden().child(content)),
                    ),
            );

        if self.palette_open {
            root = root.child(self.render_command_palette_overlay(&metrics, cx));
        }
        root
    }
}
