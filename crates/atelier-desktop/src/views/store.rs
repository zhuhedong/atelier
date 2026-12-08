//! Phase 2 — Real Dynamic Modules Manager (`设置 → 模块`).
//!
//! Connects directly to `atelier_modman::ModuleManager` for live GitHub Releases registry refresh,
//! dependency resolution, streaming `.tar.zst` download with `TaskCenter` progress, SHA-256 +
//! Ed25519 verification, atomic install, rollback, uninstall, and host self-update checks.

use crate::app::AtelierApp;
use crate::icons::{Icon, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, mono_font_family};
use crate::ui::{
    BtnKind, chip_btn, kv_row, kv_row_top, settings_card, status_dot, sub_heading, v3_btn, v3_input,
};
use crate::views::settings::section_head;
use atelier_host_core::{TaskCenter, TaskStatus};
use atelier_modman::{
    HostUpdatePlan, InstalledModuleRecord, ModuleKind, ModuleManager, RegistryManifest,
    is_newer_version,
};
use atelier_protocol::PermissionScope;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{h_flex, v_flex};
use std::collections::HashSet;
use std::sync::mpsc;

pub fn friendly_target_label(triple: &str) -> &'static str {
    match triple {
        "aarch64-apple-darwin" => "macOS Apple Silicon",
        "x86_64-apple-darwin" => "macOS Intel",
        "x86_64-pc-windows-msvc" => "Windows x64",
        "aarch64-pc-windows-msvc" => "Windows ARM64",
        "x86_64-unknown-linux-gnu" => "Linux x64",
        "aarch64-unknown-linux-gnu" => "Linux ARM64",
        _ => "当前系统",
    }
}

fn friendly_module_desc(id: &str, fallback: &str) -> String {
    match id {
        "mod-knowledge" => "笔记、网页剪藏、RSS 订阅、离线全文检索与知识问答".into(),
        "mod-ssh" => "多主机终端、文件传输、跳板机与多机广播".into(),
        "mod-db" => "数据库查询台、结构比对、数据迁移与只读助手，驱动按需下载".into(),
        "mod-rdp" => "原生远程桌面连接、清晰度调节与剪贴板互通".into(),
        "drv-postgres" => "PostgreSQL 连接与表结构、查询、迁移支持".into(),
        "drv-mysql" => "MySQL / MariaDB 连接与表结构、查询、迁移支持".into(),
        "drv-redis" => "Redis 键值浏览、命令执行与内存统计".into(),
        "drv-mongodb" => "MongoDB 集合浏览、文档查询与聚合".into(),
        "drv-clickhouse" => "ClickHouse 列式查询与表结构查看".into(),
        _ => fallback.to_string(),
    }
}

fn friendly_permission_label(scope: &PermissionScope) -> &'static str {
    match scope {
        PermissionScope::VaultSsh => "读取终端 SSH / 4A 凭据",
        PermissionScope::VaultDb => "读取数据库连接凭据",
        PermissionScope::VaultRdp => "读取远程桌面凭据",
        PermissionScope::RemoteAi => "调用已配置的远程 AI 服务",
        PermissionScope::NetworkOutbound => "访问外部网络",
        PermissionScope::KnowledgeDir => "读写本地知识库目录",
        PermissionScope::LocalShm => "使用本机共享内存渲染画面",
    }
}

pub enum StoreAsyncEvent {
    RegistryFetched {
        task_id: String,
        result: Result<(RegistryManifest, HostUpdatePlan), String>,
    },
    ModuleInstalled {
        module_id: String,
        installed_ids: Vec<String>,
        task_id: String,
        result: Result<(Vec<InstalledModuleRecord>, String), String>,
    },
}

pub struct ModuleStoreViewState {
    pub busy_module_id: Option<String>,
    pub active_install_task_id: Option<String>,
    pub refreshing_registry: bool,
    pub host_update_plan: Option<HostUpdatePlan>,
    pub pending_install_module_id: Option<String>,
    pub confirm_uninstall_id: Option<String>,
    pub confirm_rollback_id: Option<String>,
    pub search_input: Entity<InputState>,
    pub filter_installed_only: bool,
    pub located_drivers: HashSet<String>,
    pub async_tx: mpsc::Sender<StoreAsyncEvent>,
    pub async_rx: mpsc::Receiver<StoreAsyncEvent>,
    _subscriptions: Vec<Subscription>,
}

impl ModuleStoreViewState {
    pub fn new(window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder("筛选模块或数据库驱动…"));
        let sub_search = cx.subscribe_in(&search_input, window, |_, _, ev: &InputEvent, _, cx| {
            if matches!(ev, InputEvent::Change) {
                cx.notify();
            }
        });
        let (async_tx, async_rx) = mpsc::channel();
        Self {
            busy_module_id: None,
            active_install_task_id: None,
            refreshing_registry: false,
            host_update_plan: None,
            pending_install_module_id: None,
            confirm_uninstall_id: None,
            confirm_rollback_id: None,
            search_input,
            filter_installed_only: false,
            located_drivers: HashSet::new(),
            async_tx,
            async_rx,
            _subscriptions: vec![sub_search],
        }
    }

    pub fn clear_pending_confirms(&mut self) {
        self.pending_install_module_id = None;
        self.confirm_uninstall_id = None;
        self.confirm_rollback_id = None;
    }

    pub fn refresh_located_drivers(
        &mut self,
        registry: &RegistryManifest,
        hub: &mod_db::driver_hub::DriverHub,
    ) {
        self.located_drivers.clear();
        for m in &registry.modules {
            if m.kind == ModuleKind::DbDriver && hub.locate(&m.id).is_ok() {
                self.located_drivers.insert(m.id.clone());
            }
        }
    }

    pub fn drain_async_events(
        &mut self,
        registry: &mut RegistryManifest,
        installed_modules: &mut Vec<InstalledModuleRecord>,
        store_status_msg: &mut String,
        tasks: &TaskCenter,
        hub: &std::sync::Arc<mod_db::driver_hub::DriverHub>,
    ) -> bool {
        let mut changed = false;
        while let Ok(ev) = self.async_rx.try_recv() {
            changed = true;
            match ev {
                StoreAsyncEvent::RegistryFetched { task_id, result } => {
                    self.refreshing_registry = false;
                    match result {
                        Ok((manifest, update_plan)) => {
                            let count = manifest.modules.len();
                            *registry = manifest;
                            self.refresh_located_drivers(registry, hub);
                            let update_note = if update_plan.has_update {
                                format!(" · 发现主程序新版本 {}", update_plan.latest_version)
                            } else {
                                format!(" · 主程序 {} 已是最新", update_plan.current_version)
                            };
                            self.host_update_plan = Some(update_plan);
                            let msg = format!("已同步远端清单（{count} 个模块）{update_note}");
                            *store_status_msg = msg.clone();
                            tasks.update_task(&task_id, TaskStatus::Completed, Some(msg));
                        }
                        Err(err) => {
                            let msg = format!("远端清单暂不可用，继续使用本地目录：{err}");
                            *store_status_msg = msg.clone();
                            tasks.update_task(&task_id, TaskStatus::Failed(err), None);
                        }
                    }
                }
                StoreAsyncEvent::ModuleInstalled {
                    module_id,
                    installed_ids,
                    task_id,
                    result,
                } => {
                    if self.busy_module_id.as_deref() == Some(module_id.as_str()) {
                        self.busy_module_id = None;
                        self.active_install_task_id = None;
                    }
                    match result {
                        Ok((records, summary)) => {
                            *installed_modules = records;
                            for id in &installed_ids {
                                hub.invalidate_driver_cache(id);
                            }
                            self.refresh_located_drivers(registry, hub);
                            *store_status_msg = summary.clone();
                            tasks.update_task(&task_id, TaskStatus::Completed, Some(summary));
                        }
                        Err(err) => {
                            *store_status_msg = format!("安装 {module_id} 失败：{err}");
                            tasks.update_task(&task_id, TaskStatus::Failed(err), None);
                        }
                    }
                }
            }
        }
        changed
    }
}

impl AtelierApp {
    /// Opens the permission review card before installing/upgrading a module.
    pub fn store_request_install_module(&mut self, module_id: String, cx: &mut Context<Self>) {
        if self.store_state.busy_module_id.is_some() {
            self.store_status_msg = "已有模块正在安装，请稍候".into();
            cx.notify();
            return;
        }
        self.store_state.confirm_uninstall_id = None;
        self.store_state.confirm_rollback_id = None;
        self.store_state.pending_install_module_id = Some(module_id);
        cx.notify();
    }

    pub fn store_install_module(&mut self, module_id: String, cx: &mut Context<Self>) {
        if self.store_state.busy_module_id.is_some() {
            self.store_status_msg = "已有模块正在安装，请稍候".into();
            cx.notify();
            return;
        }
        self.store_state.clear_pending_confirms();
        let mirror = self.mirror_input.read(cx).value().trim().to_owned();
        self.config.modman.mirror_prefix = if mirror.is_empty() { None } else { Some(mirror) };
        self.config.modman.network = self.config.network.to_ai_client_config();
        self.save_config();

        let mod_name = self
            .registry
            .modules
            .iter()
            .find(|m| m.id == module_id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| module_id.clone());

        let task_id = self.tasks.push_task(
            "atelier-modman",
            format!("安装模块 · {mod_name}"),
            friendly_target_label(atelier_modman::current_target_triple()).to_string(),
        );
        self.tasks
            .update_task(&task_id, TaskStatus::Running { percent: 5 }, None);
        self.store_state.busy_module_id = Some(module_id.clone());
        self.store_state.active_install_task_id = Some(task_id.clone());
        self.store_status_msg = format!("正在解析依赖并下载「{mod_name}」");
        cx.notify();

        let manifest = self.registry.clone();
        let modman_cfg = self.config.modman.clone();
        let modules_dir = self.paths.modules_dir.clone();
        let tasks = self.tasks.clone();
        let tx = self.store_state.async_tx.clone();
        let wake = self.wake_notify.clone();
        let mid_clone = module_id.clone();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("modman install rt");
            let task_id_async = task_id.clone();
            let wake_async = wake.clone();
            let mut installed_ids = Vec::new();
            let result = rt.block_on(async move {
                let mut mgr = ModuleManager::open(&modules_dir, modman_cfg)
                    .map_err(|e| e.to_string())?;
                // Try fetching latest registry first, fall back to cached manifest if offline
                let effective_manifest = mgr.fetch_registry().await.unwrap_or(manifest);
                let plan = mgr
                    .resolve_install_plan(&effective_manifest, &mid_clone)
                    .map_err(|e| e.to_string())?;
                let total_steps = plan.len().max(1);
                let mut installed_names = Vec::new();
                let mut all_sig_verified = mgr.is_signature_verification_enabled();
                for (step_idx, item) in plan.iter().enumerate() {
                    let base_pct = ((step_idx * 100) / total_steps) as u8;
                    let step_span = (100 / total_steps).max(1) as u8;
                    let tid = task_id_async.clone();
                    let t_center = tasks.clone();
                    let w = wake_async.clone();
                    let rec = mgr
                        .install_module(item, None, move |prog| {
                            let sub = prog
                                .downloaded_bytes
                                .saturating_mul(step_span as u64)
                                .checked_div(prog.total_bytes)
                                .map(|v| v as u8)
                                .unwrap_or(step_span / 2);
                            let pct = (base_pct.saturating_add(sub)).min(98);
                            t_center.update_task(&tid, TaskStatus::Running { percent: pct }, None);
                            w.notify_waiters();
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                    all_sig_verified = all_sig_verified && rec.signature_verified;
                    installed_ids.push(rec.id.clone());
                    installed_names.push(format!("{} {}", rec.id, rec.version));
                }
                let records = mgr.installed_modules();
                let summary = if all_sig_verified {
                    format!("已校验哈希与 Ed25519 签名并安装：{}", installed_names.join("、"))
                } else {
                    format!(
                        "已校验 SHA-256 哈希并安装（未配置官方公钥，未验签）：{}",
                        installed_names.join("、")
                    )
                };
                Ok::<_, String>((records, summary, installed_ids))
            });
            let (ids_done, final_res) = match result {
                Ok((recs, sum, ids)) => (ids, Ok((recs, sum))),
                Err(err) => (Vec::new(), Err(err)),
            };
            let _ = tx.send(StoreAsyncEvent::ModuleInstalled {
                module_id,
                installed_ids: ids_done,
                task_id,
                result: final_res,
            });
            wake.notify_waiters();
        });
    }

    pub fn store_rollback_module(&mut self, module_id: &str, cx: &mut Context<Self>) {
        self.store_state.confirm_rollback_id = None;
        match ModuleManager::open(&self.paths.modules_dir, self.config.modman.clone())
            .and_then(|mut mgr| {
                let rec = mgr.rollback_module(module_id)?;
                Ok((rec, mgr.installed_modules()))
            }) {
            Ok((rec, list)) => {
                self.installed_modules = list;
                self.reload_db_driver_after_store_change(module_id);
                self.store_status_msg = format!("已将 {} 回滚到版本 {}", rec.id, rec.version);
            }
            Err(e) => {
                self.store_status_msg = format!("回滚失败：{e}");
            }
        }
        cx.notify();
    }

    pub fn store_uninstall_module(&mut self, module_id: &str, cx: &mut Context<Self>) {
        self.store_state.confirm_uninstall_id = None;
        match ModuleManager::open(&self.paths.modules_dir, self.config.modman.clone())
            .and_then(|mut mgr| {
                let rec = mgr.uninstall_module(module_id)?;
                Ok((rec, mgr.installed_modules()))
            }) {
            Ok((rec, list)) => {
                self.installed_modules = list;
                self.reload_db_driver_after_store_change(module_id);
                self.store_status_msg = format!("已卸载 {} {}", rec.id, rec.version);
            }
            Err(e) => {
                self.store_status_msg = format!("卸载失败：{e}");
            }
        }
        cx.notify();
    }

    fn reload_db_driver_after_store_change(&mut self, module_id: &str) {
        let hub = self.database.workbench.hub().clone();
        hub.invalidate_driver_cache(module_id);
        let id_owned = module_id.to_owned();
        let hub_bg = hub.clone();
        self.mcp.rt.spawn(async move {
            hub_bg.reload_driver(&id_owned).await;
        });
        self.store_state
            .refresh_located_drivers(&self.registry, &hub);
    }
}

fn module_icon(id: &str, kind: ModuleKind) -> Icon {
    match id {
        "mod-knowledge" => Icon::BookOpen,
        "mod-ssh" => Icon::Terminal,
        "mod-db" => Icon::Database,
        "mod-rdp" => Icon::Monitor,
        _ => match kind {
            ModuleKind::DbDriver => Icon::Puzzle,
            _ => Icon::Package,
        },
    }
}

pub fn render_module_store(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let target = atelier_modman::current_target_triple();
    let target_label = friendly_target_label(target);
    let active_install_pct = app
        .store_state
        .active_install_task_id
        .as_deref()
        .and_then(|tid| {
            app.tasks.snapshot().into_iter().find_map(|t| {
                if t.id == tid
                    && let TaskStatus::Running { percent } = t.status
                {
                    Some(percent)
                } else {
                    None
                }
            })
        });
    let search_q = app
        .store_state
        .search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let only_installed = app.store_state.filter_installed_only;
    let sig_enabled = app
        .config
        .modman
        .official_public_key_b64
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty());

    // Inline Permission Approval confirmation card before any install or upgrade
    let permission_review_card = app
        .store_state
        .pending_install_module_id
        .as_deref()
        .and_then(|pid| app.registry.modules.iter().find(|m| m.id == pid))
        .map(|m| {
            let mid_go = m.id.clone();
            let is_upgrade = app.installed_modules.iter().any(|r| r.id == m.id);
            let action_lbl = if is_upgrade { "授权并升级" } else { "授权并安装" };
            let size_label = m
                .artifacts
                .get(target)
                .map(|a| format!("{:.1} MB", a.size_bytes as f64 / 1_000_000.0))
                .unwrap_or_else(|| "当前平台暂无安装包".into());
            let mut perms_wrap = h_flex().w_full().flex_wrap().gap(px(6.0));
            if m.permissions.is_empty() {
                perms_wrap = perms_wrap.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child("该模块无需额外敏感权限"),
                );
            } else {
                for p in &m.permissions {
                    perms_wrap = perms_wrap.child(
                        div()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(dim::RAD_ROW)
                            .bg(pal.bg_1)
                            .border_1()
                            .border_color(pal.line)
                            .text_size(px(12.0))
                            .text_color(pal.text_2)
                            .child(friendly_permission_label(p)),
                    );
                }
            }
            let deps_note = (!m.requires.is_empty()).then(|| format!("依赖模块：{}", m.requires.join("、")));
            let sig_note = if sig_enabled {
                "校验策略：SHA-256 哈希 + Ed25519 官方签名双重验证"
            } else {
                "校验策略：当前仅校验 SHA-256 哈希（未配置官方 Ed25519 公钥，暂不验签）"
            };

            v_flex()
                .flex_none()
                .w_full()
                .p(px(16.0))
                .gap(px(10.0))
                .rounded(dim::RAD_CARD)
                .bg(pal.bg_2)
                .border_1()
                .border_color(pal.line_2)
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.0))
                        .items_center()
                        .child(icon_14(Icon::Shield, pal.text_1))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child(format!(
                                    "确认权限并{}「{}」v{}（{}）",
                                    if is_upgrade { "升级" } else { "安装" },
                                    m.name,
                                    m.version,
                                    size_label
                                )),
                        ),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child("该模块申请以下最小权限范围："),
                )
                .child(perms_wrap)
                .when_some(deps_note, |el, d| {
                    el.child(div().text_size(px(12.0)).text_color(pal.text_3).child(d))
                })
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(if sig_enabled { pal.text_3 } else { pal.text_2 })
                        .child(sig_note),
                )
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.0))
                        .justify_end()
                        .items_center()
                        .child(
                            v3_btn("mod-perm-cancel", "取消", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.store_state.pending_install_module_id = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            v3_btn(
                                "mod-perm-approve",
                                action_lbl,
                                Some(Icon::ShieldCheck),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store_install_module(mid_go.clone(), cx);
                            })),
                        ),
                )
        });

    let build_module_card = |indices: &[usize], cx: &mut Context<AtelierApp>| -> Div {
        let mut card = settings_card(pal);
        let row_hover = pal.raise;
        for (row_pos, &i) in indices.iter().enumerate() {
            let m = &app.registry.modules[i];
            let installed_rec = app.installed_modules.iter().find(|r| r.id == m.id);
            let is_core_running = matches!(
                m.id.as_str(),
                "mod-knowledge" | "mod-ssh" | "mod-db" | "mod-rdp"
            );
            let is_driver_located = m.kind == ModuleKind::DbDriver
                && app.store_state.located_drivers.contains(&m.id);
            let is_busy = app.store_state.busy_module_id.as_deref() == Some(m.id.as_str());

            let size_label = m
                .artifacts
                .get(target)
                .map(|a| format!("{:.1} MB", a.size_bytes as f64 / 1_000_000.0))
                .unwrap_or_else(|| "—".into());

            let mod_id_install = m.id.clone();
            let mod_id_rollback = m.id.clone();
            let mod_id_uninstall = m.id.clone();
            let has_upgrade =
                installed_rec.is_some_and(|r| is_newer_version(&r.version, &m.version));
            let has_prev = installed_rec.is_some_and(|r| r.previous_version.is_some());
            let confirming_uninstall =
                app.store_state.confirm_uninstall_id.as_deref() == Some(m.id.as_str());
            let confirming_rollback =
                app.store_state.confirm_rollback_id.as_deref() == Some(m.id.as_str());

            let state_el: AnyElement = if is_busy {
                let pct = active_install_pct.unwrap_or(15).min(100);
                let fill_w = (96.0 * (pct as f32 / 100.0)).max(6.0);
                v_flex()
                    .w_full()
                    .items_end()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_2)
                            .whitespace_nowrap()
                            .child(format!("安装中 {pct}%")),
                    )
                    .child(
                        div()
                            .w(px(96.0))
                            .h(px(4.0))
                            .rounded_full()
                            .bg(pal.raise_2)
                            .overflow_hidden()
                            .child(div().w(px(fill_w)).h_full().rounded_full().bg(pal.live)),
                    )
                    .into_any_element()
            } else if confirming_uninstall {
                let mid_go = mod_id_uninstall.clone();
                h_flex()
                    .w_full()
                    .gap(px(6.0))
                    .items_center()
                    .justify_end()
                    .child(
                        v3_btn(("mod-un-go", i), "确认卸载", None, BtnKind::Danger, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store_uninstall_module(&mid_go, cx);
                            })),
                    )
                    .child(
                        v3_btn(("mod-un-no", i), "取消", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store_state.confirm_uninstall_id = None;
                                cx.notify();
                            })),
                    )
                    .into_any_element()
            } else if confirming_rollback {
                let mid_go = mod_id_rollback.clone();
                h_flex()
                    .w_full()
                    .gap(px(6.0))
                    .items_center()
                    .justify_end()
                    .child(
                        v3_btn(("mod-rb-go", i), "确认回滚", None, BtnKind::Danger, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.store_rollback_module(&mid_go, cx);
                            })),
                    )
                    .child(
                        v3_btn(("mod-rb-no", i), "取消", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.store_state.confirm_rollback_id = None;
                                cx.notify();
                            })),
                    )
                    .into_any_element()
            } else if installed_rec.is_some() {
                h_flex()
                    .w_full()
                    .gap(px(6.0))
                    .items_center()
                    .justify_end()
                    .when(has_upgrade, |el| {
                        let mid = mod_id_install.clone();
                        el.child(
                            v3_btn(("mod-upg", i), "升级", None, BtnKind::Primary, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.store_request_install_module(mid.clone(), cx);
                                })),
                        )
                    })
                    .when(has_prev, |el| {
                        let mid = mod_id_rollback.clone();
                        el.child(
                            v3_btn(("mod-rb", i), "回滚", None, BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.store_state.confirm_uninstall_id = None;
                                    this.store_state.pending_install_module_id = None;
                                    this.store_state.confirm_rollback_id = Some(mid.clone());
                                    cx.notify();
                                })),
                        )
                    })
                    .when(!is_core_running, |el| {
                        let mid = mod_id_uninstall.clone();
                        el.child(
                            v3_btn(("mod-un", i), "卸载", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.store_state.confirm_rollback_id = None;
                                    this.store_state.pending_install_module_id = None;
                                    this.store_state.confirm_uninstall_id = Some(mid.clone());
                                    cx.notify();
                                })),
                        )
                    })
                    .when(is_core_running && !has_upgrade, |el| {
                        el.child(
                            h_flex()
                                .gap(px(6.0))
                                .items_center()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child(status_dot(true, pal))
                                .child(div().whitespace_nowrap().child("运行中")),
                        )
                    })
                    .into_any_element()
            } else if is_core_running {
                h_flex()
                    .w_full()
                    .gap(px(6.0))
                    .items_center()
                    .justify_end()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(status_dot(true, pal))
                    .child(div().whitespace_nowrap().child("运行中"))
                    .into_any_element()
            } else if is_driver_located {
                h_flex()
                    .w_full()
                    .gap(px(6.0))
                    .items_center()
                    .justify_end()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(status_dot(true, pal))
                    .child(div().whitespace_nowrap().child("已安装"))
                    .into_any_element()
            } else {
                h_flex()
                    .w_full()
                    .justify_end()
                    .child(
                        v3_btn(
                            ("mod-install", i),
                            "安装",
                            Some(Icon::Download),
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.store_request_install_module(mod_id_install.clone(), cx);
                        })),
                    )
                    .into_any_element()
            };

            let desc = friendly_module_desc(&m.id, &m.description);
            let ver_display = match installed_rec {
                Some(r) if is_newer_version(&r.version, &m.version) => {
                    format!("{} → {}", r.version, m.version)
                }
                Some(r) => r.version.clone(),
                None => m.version.clone(),
            };
            card = card.child(
                h_flex()
                    .id(("mod-card", i))
                    .flex_none()
                    .w_full()
                    .min_h(px(56.0))
                    .px(px(16.0))
                    .py(px(8.0))
                    .gap(px(12.0))
                    .items_center()
                    .when(row_pos > 0, |el| el.border_t_1().border_color(pal.line))
                    .hover(move |s| s.bg(row_hover))
                    .child(icon_16(module_icon(&m.id, m.kind), pal.text_3))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .line_height(px(20.0))
                                    .text_color(pal.text_1)
                                    .truncate()
                                    .child(m.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_3)
                                    .truncate()
                                    .child(desc),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(72.0))
                            .text_right()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .truncate()
                            .child(ver_display),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(60.0))
                            .text_right()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .child(size_label),
                    )
                    .child(div().flex_none().w(px(216.0)).child(state_el)),
            );
        }
        card
    };

    let matches_filter = |m: &atelier_modman::RegistryModule| -> bool {
        if only_installed {
            let is_core = matches!(
                m.id.as_str(),
                "mod-knowledge" | "mod-ssh" | "mod-db" | "mod-rdp"
            );
            let is_inst = app.installed_modules.iter().any(|r| r.id == m.id)
                || app.store_state.located_drivers.contains(&m.id);
            if !is_core && !is_inst {
                return false;
            }
        }
        if search_q.is_empty() {
            return true;
        }
        let desc = friendly_module_desc(&m.id, &m.description);
        m.id.to_ascii_lowercase().contains(&search_q)
            || m.name.to_ascii_lowercase().contains(&search_q)
            || desc.to_ascii_lowercase().contains(&search_q)
    };

    let core_indices: Vec<usize> = app
        .registry
        .modules
        .iter()
        .enumerate()
        .filter(|(_, m)| m.kind != ModuleKind::DbDriver && matches_filter(m))
        .map(|(i, _)| i)
        .collect();
    let drv_indices: Vec<usize> = app
        .registry
        .modules
        .iter()
        .enumerate()
        .filter(|(_, m)| m.kind == ModuleKind::DbDriver && matches_filter(m))
        .map(|(i, _)| i)
        .collect();

    let host_update_banner = app
        .store_state
        .host_update_plan
        .as_ref()
        .filter(|p| p.has_update)
        .map(|plan| {
            let dl_url = plan.download_url.clone();
            settings_card(pal).child(
                h_flex()
                    .flex_none()
                    .w_full()
                    .px(px(16.0))
                    .py(px(12.0))
                    .gap(px(12.0))
                    .items_center()
                    .child(status_dot(true, pal))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .line_height(px(20.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.text_1)
                                    .child(format!("发现主程序新版本 {}", plan.latest_version)),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_3)
                                    .truncate()
                                    .child(format!(
                                        "当前版本 {} · {}",
                                        plan.current_version, target_label
                                    )),
                            ),
                    )
                    .when_some(dl_url, |el, url| {
                        let url_copy = url.clone();
                        el.child(
                            v3_btn(
                                "open-host-dl-banner",
                                "前往下载",
                                Some(Icon::ExternalLink),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.open_url(&url);
                                this.store_status_msg = "已在浏览器中打开主程序下载页".into();
                                cx.notify();
                            })),
                        )
                        .child(
                            crate::ui::icon_btn_tip(
                                "copy-host-dl-banner",
                                Icon::Copy,
                                false,
                                "复制下载链接",
                                None,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(url_copy.clone()));
                                this.store_status_msg = "已复制主程序新版本下载链接".into();
                                cx.notify();
                            })),
                        )
                    }),
            )
        });

    let update_row_text = match &app.store_state.host_update_plan {
        Some(plan) if plan.has_update => format!(
            "当前 {} → 新版本 {}",
            plan.current_version, plan.latest_version
        ),
        Some(plan) => format!("当前版本 {} 已是最新", plan.current_version),
        None => format!("当前版本 {} · {target_label}", env!("CARGO_PKG_VERSION")),
    };

    let source_card = settings_card(pal)
        .child(
            kv_row_top("下载镜像", true, pal).child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(8.0))
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input(&app.mirror_input, pal.bg_1, true)),
                            )
                            .child(
                                v3_btn("save-mirror-btn", "保存", None, BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let m = this.mirror_input.read(cx).value().trim().to_owned();
                                        this.config.modman.mirror_prefix =
                                            (!m.is_empty()).then_some(m);
                                        this.save_config();
                                        this.store_status_msg = if this.config.modman.mirror_prefix.is_some() {
                                            "已保存下载镜像前缀".into()
                                        } else {
                                            "已清除镜像前缀，恢复直连".into()
                                        };
                                        cx.notify();
                                    })),
                            )
                            .child(
                                crate::ui::v3_btn_state(
                                    "refresh-registry",
                                    if app.store_state.refreshing_registry {
                                        "同步中"
                                    } else {
                                        "检查更新"
                                    },
                                    Some(Icon::Sync),
                                    BtnKind::Secondary,
                                    false,
                                    app.store_state.refreshing_registry,
                                    pal,
                                )
                                .when(!app.store_state.refreshing_registry, |el| {
                                    el.on_click(cx.listener(|this, _, _, cx| {
                                        this.trigger_remote_registry_refresh(cx);
                                    }))
                                }),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(if app.store_status_msg.contains("失败") {
                                pal.danger
                            } else {
                                pal.text_3
                            })
                            .child(app.store_status_msg.clone()),
                    ),
            ),
        )
        .child(
            kv_row("主程序版本", false, pal)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_2)
                        .child(update_row_text),
                )
                .when_some(
                    app.store_state
                        .host_update_plan
                        .as_ref()
                        .filter(|p| p.has_update)
                        .and_then(|p| p.download_url.clone()),
                    |el, url| {
                        let url_copy = url.clone();
                        el.child(
                            v3_btn(
                                "open-host-dl",
                                "前往下载",
                                Some(Icon::ExternalLink),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.open_url(&url);
                                this.store_status_msg = "已在浏览器中打开主程序下载页".into();
                                cx.notify();
                            })),
                        )
                        .child(
                            crate::ui::icon_btn_tip(
                                "copy-host-dl",
                                Icon::Copy,
                                false,
                                "复制下载链接",
                                None,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(url_copy.clone()));
                                this.store_status_msg = "已复制主程序新版本下载链接".into();
                                cx.notify();
                            })),
                        )
                    },
                ),
        );

    let filter_bar = h_flex()
        .flex_none()
        .w_full()
        .mb(px(14.0))
        .gap(px(8.0))
        .items_center()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(v3_input(&app.store_state.search_input, pal.bg_2, false)),
        )
        .child(
            chip_btn(
                "store-filter-inst",
                if only_installed {
                    "已安装 ✓"
                } else {
                    "仅看已安装"
                },
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.store_state.filter_installed_only = !this.store_state.filter_installed_only;
                cx.notify();
            })),
        );

    let mut page = v_flex().w_full().child(section_head(
        "模块",
        "按需下载数据库驱动与独立模块。安装前会展示所需权限并校验文件哈希，配置官方公钥时同步校验 Ed25519 签名，失败时自动保留旧版本",
        pal,
    ));

    if let Some(banner) = host_update_banner {
        page = page.child(banner).child(div().flex_none().h(px(16.0)));
    }
    if let Some(review) = permission_review_card {
        page = page.child(review).child(div().flex_none().h(px(16.0)));
    }
    page = page.child(filter_bar);
    if core_indices.is_empty() && drv_indices.is_empty() {
        page = page.child(
            settings_card(pal).child(
                div()
                    .px(px(16.0))
                    .py(px(20.0))
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child("没有匹配的模块或驱动"),
            ),
        );
    } else {
        if !core_indices.is_empty() {
            page = page.child(build_module_card(&core_indices, cx));
        }
        if !drv_indices.is_empty() {
            page = page
                .child(sub_heading("数据库驱动", pal))
                .child(build_module_card(&drv_indices, cx));
        }
    }
    page.child(sub_heading("更新与镜像", pal))
        .child(source_card)
        .into_any_element()
}
