//! Phase 2 — Local Loopback MCP Server Control Panel (`设置 → 本地 MCP`).
//!
//! Controls both the Knowledge MCP server (`mod-knowledge`) and the Read-Only Database MCP server
//! (`mod-db`) bound strictly to `127.0.0.1` with Bearer token authentication, `ai_exclude` isolation,
//! per-connection `mcp_enabled` opt-in, and one-click client config copy (Claude Code / Cursor / Codex).

use crate::app::AtelierApp;
use crate::icons::{Icon, icon_14};
use crate::theme::{AtelierPalette, format_thousands, mono_font_family};
use crate::ui::{
    BtnKind, kv_row, kv_row_top, settings_card, status_dot, sub_heading, toggle_switch, v3_btn,
    v3_input,
};
use crate::views::settings::section_head;
use atelier_host_core::{HostConfig, TaskStatus};
use atelier_vault::{SecretScope, SecretValue};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{h_flex, v_flex};
use mod_db::devkit::mcp::{DbMcpHandler, McpConfig as DbMcpConfig, serve_mcp_http};
use mod_knowledge::index::KnowledgeIndex;
use mod_knowledge::mcp::{KnowledgeMcpConfig, KnowledgeMcpServer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use zeroize::Zeroizing;

pub struct McpViewState {
    pub rt: Arc<tokio::runtime::Runtime>,
    pub knowledge_port_input: Entity<InputState>,
    pub db_port_input: Entity<InputState>,
    pub active_token: Option<Zeroizing<String>>,
    pub confirm_rotate_token: bool,
    pub knowledge_server: Option<KnowledgeMcpServer>,
    pub knowledge_space_id: Option<String>,
    pub db_handler: Option<Arc<DbMcpHandler>>,
    pub db_server_addr: Option<SocketAddr>,
    pub db_shutdown_tx: Option<watch::Sender<bool>>,
    pub status_msg: String,
    _subscriptions: Vec<Subscription>,
}

impl McpViewState {
    pub fn new(config: &HostConfig, window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_name("atelier-mcp")
                .build()
                .expect("build mcp runtime"),
        );
        let k_port = config.mcp.knowledge_port.to_string();
        let d_port = config.mcp.db_port.to_string();
        let knowledge_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(k_port)
                .placeholder("17821")
        });
        let db_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(d_port)
                .placeholder("17822")
        });
        let sub_k = cx.subscribe_in(
            &knowledge_port_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.mcp_toggle_knowledge_server(cx);
                }
            },
        );
        let sub_d = cx.subscribe_in(
            &db_port_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.mcp_toggle_db_server(cx);
                }
            },
        );
        Self {
            rt,
            knowledge_port_input,
            db_port_input,
            active_token: None,
            confirm_rotate_token: false,
            knowledge_server: None,
            knowledge_space_id: None,
            db_handler: None,
            db_server_addr: None,
            db_shutdown_tx: None,
            status_msg: "服务仅在本机运行，需携带令牌访问".into(),
            _subscriptions: vec![sub_k, sub_d],
        }
    }

    pub fn knowledge_addr(&self) -> Option<SocketAddr> {
        self.knowledge_server.as_ref().map(|s| s.local_addr())
    }

    pub fn is_knowledge_running(&self) -> bool {
        self.knowledge_server.is_some()
    }

    pub fn is_db_running(&self) -> bool {
        self.db_server_addr.is_some()
    }
}

impl Drop for McpViewState {
    fn drop(&mut self) {
        if let Some(tx) = self.db_shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(mut srv) = self.knowledge_server.take()
            && let Some(tx) = srv.take_shutdown_sender()
        {
            let _ = tx.send(());
        }
    }
}

fn parse_mcp_port(raw: &str, label: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    let port = trimmed
        .parse::<u16>()
        .map_err(|_| format!("{label}端口无效「{trimmed}」，请输入 1024–65535 之间的数字"))?;
    if port < 1024 {
        return Err(format!("{label}端口 {port} 过小，请使用 1024–65535 之间的本地端口"));
    }
    Ok(port)
}

impl AtelierApp {
    fn ensure_mcp_token(&mut self) -> Result<Zeroizing<String>, String> {
        if let Some(tok) = &self.mcp.active_token {
            return Ok(tok.clone());
        }
        let sec_id = self.config.mcp.token_secret_id.clone();
        let mut migrated_id: Option<String> = None;
        let existing_or_new: Result<(Zeroizing<String>, Option<String>), String> = {
            let Ok(mut v) = self.vault.lock() else {
                return Err("无法访问保险库".into());
            };
            v.check_idle_lock();
            if v.is_locked() {
                let _ = v.try_auto_unlock_with_os_keyring();
            }
            if v.is_locked() {
                Err("保险库已锁定，请先在「设置 → 保险库」解锁后再启动或读取本地 MCP 令牌".into())
            } else {
                let meta_opt = v
                    .peek_metadata()
                    .ok()
                    .and_then(|list| list.into_iter().find(|m| m.id == sec_id));
                match meta_opt {
                    Some(meta)
                        if matches!(meta.scope, SecretScope::LocalMcp | SecretScope::RemoteAi) =>
                    {
                        let val = v
                            .get_secret_for_host(&sec_id)
                            .map_err(|_| "读取本地 MCP 令牌失败".to_string())?;
                        let tok_str = val.expose().to_owned();
                        // Automatically migrate legacy RemoteAi-scoped MCP tokens into host-only LocalMcp scope.
                        if meta.scope == SecretScope::RemoteAi
                            && let Ok(updated) = v.put_secret(
                                Some(sec_id.clone()),
                                "本地 MCP 访问令牌",
                                SecretScope::LocalMcp,
                                SecretValue::new(tok_str.clone()),
                            )
                        {
                            migrated_id = Some(updated.id);
                        }
                        Ok((Zeroizing::new(tok_str), migrated_id))
                    }
                    Some(meta) => Err(format!(
                        "密钥「{}」属于 {} 作用域，不能用作本地 MCP 令牌",
                        sec_id,
                        meta.scope.label()
                    )),
                    None => {
                        let generated = format!(
                            "atl_mcp_{}{}",
                            uuid::Uuid::new_v4().simple(),
                            &uuid::Uuid::new_v4().simple().to_string()[..8]
                        );
                        let meta = v
                            .put_secret(
                                Some(sec_id),
                                "本地 MCP 访问令牌",
                                SecretScope::LocalMcp,
                                SecretValue::new(generated.clone()),
                            )
                            .map_err(|_| "写入保险库失败，请检查保险库状态".to_string())?;
                        Ok((Zeroizing::new(generated), Some(meta.id)))
                    }
                }
            }
        };

        let (tok, saved_id) = existing_or_new?;
        if let Some(id) = saved_id {
            self.config.mcp.token_secret_id = id;
            self.save_config();
        }
        self.sync_vault_state();
        self.mcp.active_token = Some(tok.clone());
        Ok(tok)
    }

    pub fn mcp_rotate_token(&mut self, cx: &mut Context<Self>) {
        if !self.mcp.confirm_rotate_token {
            self.mcp.confirm_rotate_token = true;
            self.mcp.status_msg =
                "轮换令牌后外部编码助手需更新配置，请再次点击「确认轮换」执行".into();
            cx.notify();
            return;
        }
        self.mcp.confirm_rotate_token = false;
        let generated = format!(
            "atl_mcp_{}{}",
            uuid::Uuid::new_v4().simple(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let sec_id = self.config.mcp.token_secret_id.clone();
        let save_res = if let Ok(mut v) = self.vault.lock() {
            v.check_idle_lock();
            if v.is_locked() {
                let _ = v.try_auto_unlock_with_os_keyring();
            }
            if v.is_locked() {
                Err("保险库已锁定，请先在「设置 → 保险库」解锁后再轮换令牌".to_string())
            } else {
                v.put_secret(
                    Some(sec_id),
                    "本地 MCP 访问令牌",
                    SecretScope::LocalMcp,
                    SecretValue::new(generated.clone()),
                )
                .map(|m| m.id)
                .map_err(|_| "保存新令牌到保险库失败".to_string())
            }
        } else {
            Err("无法访问保险库".to_string())
        };
        match save_res {
            Ok(id) => {
                self.config.mcp.token_secret_id = id;
                self.save_config();
                self.sync_vault_state();
                // Hot-reload the new token into both running local MCP servers immediately (zero 401 desync).
                if let Some(srv) = &self.mcp.knowledge_server {
                    srv.update_token(generated.clone());
                }
                if let Some(handler) = &self.mcp.db_handler {
                    let _ = handler.update_token(generated.clone());
                }
                self.mcp.active_token = Some(Zeroizing::new(generated));
                self.mcp.status_msg =
                    "已轮换访问令牌并即时同步至运行中的 MCP 服务（请重新复制客户端配置）".into();
            }
            Err(err) => {
                self.mcp.status_msg = err;
            }
        }
        cx.notify();
    }

    fn mcp_start_knowledge_on_port(&mut self, port: u16) -> Result<SocketAddr, String> {
        if let Some(db_addr) = self.mcp.db_server_addr
            && db_addr.port() == port
        {
            return Err(format!("端口 {port} 已被数据库只读 MCP 占用，请换一个端口"));
        }
        let Some(space) = self
            .knowledge
            .spaces
            .get(self.knowledge.active_space_idx)
            .cloned()
        else {
            return Err("当前没有可用的知识空间".into());
        };
        let space_id = space.id.clone();
        let db_path = self
            .paths
            .cache_dir
            .join("knowledge")
            .join(format!("{}.db", space.id));
        let index = KnowledgeIndex::open(space, &db_path)
            .map(|idx| Arc::new(Mutex::new(idx)))
            .map_err(|e| format!("打开知识库索引失败：{e}"))?;

        let token = self.ensure_mcp_token()?;
        let cfg = KnowledgeMcpConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            token: token.as_str().to_owned(),
        };
        let server = self
            .mcp
            .rt
            .block_on(KnowledgeMcpServer::start(cfg, index))
            .map_err(|e| format!("启动知识库 MCP 失败：{e}"))?;
        let bound = server.local_addr();
        self.mcp.knowledge_server = Some(server);
        self.mcp.knowledge_space_id = Some(space_id);
        Ok(bound)
    }

    fn mcp_start_db_on_port(&mut self, port: u16) -> Result<SocketAddr, String> {
        if let Some(k_addr) = self.mcp.knowledge_addr()
            && k_addr.port() == port
        {
            return Err(format!("端口 {port} 已被知识库 MCP 占用，请换一个端口"));
        }
        let token = self.ensure_mcp_token()?;
        let mut cfg = DbMcpConfig::new(token.as_str().to_owned());
        cfg.bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let handler = DbMcpHandler::new(self.database.workbench.clone(), cfg)
            .map(Arc::new)
            .map_err(|e| format!("初始化数据库 MCP 失败：{e}"))?;
        let (tx, rx) = watch::channel(false);
        let addr = self
            .mcp
            .rt
            .block_on(serve_mcp_http(Arc::clone(&handler), rx))
            .map_err(|e| format!("启动数据库 MCP 失败：{e}"))?;
        self.mcp.db_handler = Some(handler);
        self.mcp.db_server_addr = Some(addr);
        self.mcp.db_shutdown_tx = Some(tx);
        Ok(addr)
    }

    /// Auto-starts persisted MCP services on startup or immediately after Vault unlock.
    pub fn mcp_autostart_if_configured(&mut self) {
        if !self.config.mcp.knowledge_enabled && !self.config.mcp.db_enabled {
            return;
        }
        if self.config.mcp.knowledge_enabled && !self.mcp.is_knowledge_running() {
            let port = self.config.mcp.knowledge_port;
            match self.mcp_start_knowledge_on_port(port) {
                Ok(bound) => {
                    self.mcp.status_msg = format!("知识库 MCP 已自动启动：http://{bound}/mcp");
                }
                Err(err) => {
                    self.mcp.status_msg = err;
                }
            }
        }
        if self.config.mcp.db_enabled && !self.mcp.is_db_running() {
            let port = self.config.mcp.db_port;
            match self.mcp_start_db_on_port(port) {
                Ok(bound) => {
                    self.mcp.status_msg = format!("数据库只读 MCP 已自动启动：http://{bound}/mcp");
                }
                Err(err) => {
                    self.mcp.status_msg = err;
                }
            }
        }
    }

    /// Keeps a running Knowledge MCP server bound to the currently selected Knowledge Space.
    pub fn mcp_sync_knowledge_space(&mut self) {
        if self.mcp.knowledge_server.is_none() {
            return;
        }
        let Some(space) = self
            .knowledge
            .spaces
            .get(self.knowledge.active_space_idx)
            .cloned()
        else {
            return;
        };
        if self.mcp.knowledge_space_id.as_deref() == Some(space.id.as_str()) {
            return;
        }
        let db_path = self
            .paths
            .cache_dir
            .join("knowledge")
            .join(format!("{}.db", space.id));
        if let Ok(idx) = KnowledgeIndex::open(space.clone(), &db_path)
            && let Some(srv) = &self.mcp.knowledge_server
        {
            srv.swap_index(Arc::new(Mutex::new(idx)));
            self.mcp.knowledge_space_id = Some(space.id);
        }
    }

    pub fn mcp_toggle_knowledge_server(&mut self, cx: &mut Context<Self>) {
        if let Some(mut srv) = self.mcp.knowledge_server.take() {
            if let Some(tx) = srv.take_shutdown_sender() {
                let _ = tx.send(());
            }
            self.mcp.knowledge_space_id = None;
            self.config.mcp.knowledge_enabled = false;
            self.save_config();
            self.mcp.status_msg = "知识库 MCP 服务已停止".into();
            cx.notify();
            return;
        }

        let raw_port = self.mcp.knowledge_port_input.read(cx).value().to_string();
        let port = match parse_mcp_port(&raw_port, "知识库 MCP ") {
            Ok(p) => p,
            Err(err) => {
                self.mcp.status_msg = err;
                cx.notify();
                return;
            }
        };
        match self.mcp_start_knowledge_on_port(port) {
            Ok(bound) => {
                self.config.mcp.knowledge_enabled = true;
                self.config.mcp.knowledge_port = bound.port();
                self.save_config();
                self.mcp.status_msg = format!("知识库 MCP 已启动：http://{bound}/mcp");
                let tid = self.tasks.push_task(
                    "mod-knowledge",
                    "知识库本地 MCP 已启动",
                    format!("http://{bound}/mcp"),
                );
                self.tasks.update_task(&tid, TaskStatus::Completed, None);
            }
            Err(err) => {
                self.mcp.status_msg = err;
            }
        }
        cx.notify();
    }

    pub fn mcp_toggle_db_server(&mut self, cx: &mut Context<Self>) {
        if let Some(tx) = self.mcp.db_shutdown_tx.take() {
            let _ = tx.send(true);
            self.mcp.db_server_addr = None;
            self.mcp.db_handler = None;
            self.config.mcp.db_enabled = false;
            self.save_config();
            self.mcp.status_msg = "数据库只读 MCP 服务已停止".into();
            cx.notify();
            return;
        }

        let raw_port = self.mcp.db_port_input.read(cx).value().to_string();
        let port = match parse_mcp_port(&raw_port, "数据库 MCP ") {
            Ok(p) => p,
            Err(err) => {
                self.mcp.status_msg = err;
                cx.notify();
                return;
            }
        };
        match self.mcp_start_db_on_port(port) {
            Ok(addr) => {
                self.config.mcp.db_enabled = true;
                self.config.mcp.db_port = addr.port();
                self.save_config();
                self.mcp.status_msg = format!("数据库只读 MCP 已启动：http://{addr}/mcp");
                let tid = self.tasks.push_task(
                    "mod-db",
                    "数据库只读 MCP 已启动",
                    format!("http://{addr}/mcp"),
                );
                self.tasks.update_task(&tid, TaskStatus::Completed, None);
            }
            Err(err) => {
                self.mcp.status_msg = err;
            }
        }
        cx.notify();
    }

    pub fn mcp_toggle_db_connection_opt_in(&mut self, conn_id: &str, cx: &mut Context<Self>) {
        if let Some(mut entry) = self.database.workbench.connection(conn_id) {
            if entry.config.ai_exclude {
                self.mcp.status_msg = "该连接已标为仅本机，不可向 MCP 暴露".into();
                cx.notify();
                return;
            }
            entry.mcp_enabled = !entry.mcp_enabled;
            let enabled = entry.mcp_enabled;
            let name = entry.config.name.clone();
            match self.database.workbench.upsert_connection(entry) {
                Ok(()) => {
                    self.database.connections = self.database.workbench.connections();
                    self.mcp.status_msg = if enabled {
                        format!("已向只读 MCP 开放连接「{name}」")
                    } else {
                        format!("已对 MCP 隐藏连接「{name}」")
                    };
                }
                Err(e) => {
                    self.mcp.status_msg = format!("更新连接 MCP 权限失败：{e}");
                }
            }
        }
        cx.notify();
    }

    pub fn mcp_copy_client_config(&mut self, cx: &mut Context<Self>) {
        let token = match self.ensure_mcp_token() {
            Ok(t) => t,
            Err(err) => {
                self.mcp.status_msg = err;
                cx.notify();
                return;
            }
        };
        let k_port = self
            .mcp
            .knowledge_addr()
            .map(|a| a.port())
            .unwrap_or(self.config.mcp.knowledge_port);
        let d_port = self
            .mcp
            .db_server_addr
            .map(|a| a.port())
            .unwrap_or(self.config.mcp.db_port);

        let snippet = serde_json::json!({
            "mcpServers": {
                "atelier-knowledge": {
                    "type": "http",
                    "url": format!("http://127.0.0.1:{k_port}/mcp"),
                    "headers": {
                        "Authorization": format!("Bearer {}", token.as_str())
                    }
                },
                "atelier-db-readonly": {
                    "type": "http",
                    "url": format!("http://127.0.0.1:{d_port}/mcp"),
                    "headers": {
                        "Authorization": format!("Bearer {}", token.as_str())
                    }
                }
            }
        });
        let text = serde_json::to_string_pretty(&snippet).unwrap_or_default();
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.mcp.status_msg = "已复制 MCP 配置，可粘贴到 Claude Code / Cursor / Codex".into();
        cx.notify();
    }
}

fn port_box(inp: &Entity<InputState>, pal: &AtelierPalette) -> Div {
    div()
        .flex_none()
        .w(px(96.0))
        .child(v3_input(inp, pal.bg_1, true))
}

pub fn render_mcp_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let k_on = app.mcp.is_knowledge_running();
    let d_on = app.mcp.is_db_running();
    let k_stats = app.mcp.knowledge_server.as_ref().map(|s| s.stats());

    let k_sub = if let Some(addr) = app.mcp.knowledge_addr() {
        let reqs = k_stats.as_ref().map(|s| s.total_requests).unwrap_or(0);
        format!("http://{addr}/mcp · 已处理 {} 次", format_thousands(reqs as usize))
    } else {
        "未启动 · 仅暴露非仅本机文档的检索与阅读".into()
    };

    let d_sub = if let Some(addr) = app.mcp.db_server_addr {
        let enabled_cnt = app
            .database
            .connections
            .iter()
            .filter(|c| c.mcp_enabled && !c.config.ai_exclude)
            .count();
        format!("http://{addr}/mcp · 已开放 {enabled_cnt} 个只读连接")
    } else {
        "未启动 · 强制单条只读查询并自动遮蔽敏感列".into()
    };

    let services_card = settings_card(pal)
        .child(
            kv_row("知识库服务", true, pal)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(
                            h_flex()
                                .gap(px(8.0))
                                .items_center()
                                .child(status_dot(k_on, pal))
                                .child(div().text_color(pal.text_1).child(if k_on {
                                    "运行中"
                                } else {
                                    "已停止"
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(k_sub),
                        ),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .child(port_box(&app.mcp.knowledge_port_input, pal))
                        .child(
                            v3_btn(
                                "mcp-toggle-kn",
                                if k_on { "停止" } else { "启动" },
                                Some(if k_on { Icon::CircleStop } else { Icon::Play }),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.mcp_toggle_knowledge_server(cx);
                            })),
                        ),
                ),
        )
        .child(
            kv_row("数据库只读服务", false, pal)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(
                            h_flex()
                                .gap(px(8.0))
                                .items_center()
                                .child(status_dot(d_on, pal))
                                .child(div().text_color(pal.text_1).child(if d_on {
                                    "运行中"
                                } else {
                                    "已停止"
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(d_sub),
                        ),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .child(port_box(&app.mcp.db_port_input, pal))
                        .child(
                            v3_btn(
                                "mcp-toggle-db",
                                if d_on { "停止" } else { "启动" },
                                Some(if d_on { Icon::CircleStop } else { Icon::Play }),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.mcp_toggle_db_server(cx);
                            })),
                        ),
                ),
        )
        .child(
            kv_row_top("访问令牌", false, pal).child(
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
                                    .truncate()
                                    .font_family(mono_font_family())
                                    .text_size(px(12.0))
                                    .line_height(px(20.0))
                                    .text_color(pal.text_1)
                                    .child(if app.mcp.active_token.is_some() {
                                        "atl_mcp_••••••••••••••••"
                                    } else {
                                        "首次启动或复制配置时自动生成"
                                    }),
                            )
                            .child(
                                h_flex()
                                    .flex_none()
                                    .gap(px(8.0))
                                    .items_center()
                                    .child(
                                        v3_btn(
                                            "mcp-rotate",
                                            if app.mcp.confirm_rotate_token {
                                                "确认轮换"
                                            } else {
                                                "轮换令牌"
                                            },
                                            Some(Icon::KeyRound),
                                            if app.mcp.confirm_rotate_token {
                                                BtnKind::Danger
                                            } else {
                                                BtnKind::Secondary
                                            },
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.mcp_rotate_token(cx);
                                        })),
                                    )
                                    .when(app.mcp.confirm_rotate_token, |el| {
                                        el.child(
                                            v3_btn(
                                                "mcp-rotate-cancel",
                                                "取消",
                                                None,
                                                BtnKind::Ghost,
                                                false,
                                                pal,
                                            )
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.mcp.confirm_rotate_token = false;
                                                this.mcp.status_msg =
                                                    "服务仅在本机运行，需携带令牌访问".into();
                                                cx.notify();
                                            })),
                                        )
                                    })
                                    .child(
                                        v3_btn(
                                            "mcp-copy-json",
                                            "复制配置",
                                            Some(Icon::Copy),
                                            BtnKind::Primary,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.mcp_copy_client_config(cx);
                                        })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(
                                if app.mcp.status_msg.contains("失败")
                                    || app.mcp.status_msg.contains("锁定")
                                    || app.mcp.status_msg.contains("无效")
                                    || app.mcp.status_msg.contains("占用")
                                    || app.mcp.status_msg.contains("过小")
                                    || app.mcp.status_msg.contains("不可")
                                    || app.mcp.status_msg.contains("不能")
                                {
                                    pal.danger
                                } else {
                                    pal.text_3
                                },
                            )
                            .child(app.mcp.status_msg.clone()),
                    ),
            ),
        );

    // Per-connection opt-in table for Database MCP
    let mut conn_card = settings_card(pal).child(
        h_flex()
            .flex_none()
            .w_full()
            .h(px(36.0))
            .px(px(16.0))
            .gap(px(12.0))
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(div().flex_1().min_w_0().child("数据库连接"))
            .child(div().flex_none().w(px(128.0)).child("状态"))
            .child(div().flex_none().w(px(72.0)).text_right().child("开放只读")),
    );

    if app.database.connections.is_empty() {
        conn_card = conn_card.child(
            div()
                .flex_none()
                .px(px(16.0))
                .py(px(16.0))
                .border_t_1()
                .border_color(pal.line)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child("尚未添加数据库连接"),
        );
    } else {
        let row_hover = pal.raise;
        for (i, c) in app.database.connections.iter().enumerate() {
            let cid = c.config.id.clone();
            let excluded = c.config.ai_exclude;
            let on = c.mcp_enabled && !excluded;
            let state_txt = if excluded {
                "仅本机 · 不发给 AI"
            } else if on {
                "已开放只读"
            } else {
                "默认隐藏"
            };
            let right_ctrl: AnyElement = if excluded {
                h_flex()
                    .flex_none()
                    .w(px(72.0))
                    .gap(px(4.0))
                    .items_center()
                    .justify_end()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(icon_14(Icon::EyeOff, pal.text_3))
                    .child("仅本机")
                    .into_any_element()
            } else {
                h_flex()
                    .flex_none()
                    .w(px(72.0))
                    .justify_end()
                    .child(
                        toggle_switch(("mcp-db-sw", i), on, pal).on_click(cx.listener(
                            move |this, _, _, cx| {
                                this.mcp_toggle_db_connection_opt_in(&cid, cx);
                            },
                        )),
                    )
                    .into_any_element()
            };

            conn_card = conn_card.child(
                h_flex()
                    .id(("mcp-db-row", i))
                    .flex_none()
                    .w_full()
                    .h(px(44.0))
                    .px(px(16.0))
                    .gap(px(12.0))
                    .items_center()
                    .border_t_1()
                    .border_color(pal.line)
                    .hover(move |s| s.bg(row_hover))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(if excluded { pal.text_3 } else { pal.text_1 })
                            .child(c.config.name.clone()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(128.0))
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .truncate()
                            .child(state_txt),
                    )
                    .child(right_ctrl),
            );
        }
    }

    v_flex()
        .w_full()
        .child(section_head(
            "本地 MCP",
            "让外部编码助手安全检索你的知识库和只读数据库。服务仅在本机运行，标为仅本机的内容不会暴露",
            pal,
        ))
        .child(services_card)
        .child(sub_heading("允许只读访问的数据库连接", pal))
        .child(conn_card)
        .into_any_element()
}
