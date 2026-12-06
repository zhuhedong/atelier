//! Track C: Formal GPUI SSH & 4A Bastion Terminal view (`views/ssh.rs`) backed by real `mod-ssh`.
//!
//! Capabilities (RFC-03 + PLAN.md Track C):
//! - Asset tree (`SshAssetStore` persisted at `data_dir/ssh_assets.toml`): groups, 4A UGate gateways,
//!   virtual hosts, `prod` crimson border guard, read-only `~/.ssh/config` one-click import, and
//!   Portal URI parser (`ssh://` / `ugate://` / `xshell://`, ephemeral tokens kept in `Zeroizing`).
//! - Multi-session terminal tabs: real OS PTY (`LocalTerminalSession` macOS Zsh/Bash + Windows ConPTY)
//!   and real pure-Rust SSH2 (`LiveSshSession` via `russh` + TOFU host-key check + `BastionExpectEngine`
//!   ANSI-stripping 4A TOTP/MFA state machine + `SessionLogger` secret-redacted logging).
//! - Xshell-style regex `HighlightSet` coloring (`nginx-ops`, `java-spring`, `linux-sys`) on live grid.
//! - 3-layer `BroadcastCoordinator` banner (per-tab mute, 4A `ShellReady` gate, `prod` alert + panic stop).
//! - Bottom Xshell Compose Bar + `SafetyGuard` confirmation banner + Quick Command Bar reading directly
//!   from `mod-knowledge` (`atelier:ssh` single source of truth; clicking ONLY fills Compose Bar).
//! - Lightweight Server Monitor bar (4A `Bastion4a` strictly silenced via `should_enable_monitor_probe`).
//! - SFTP Sidebar (OSC 7 follow) / Dual-Pane switcher (`SftpRemoteClient` `list_dir`, `< 5 MiB` remote
//!   config editor with `mtime` optimistic lock, `TransferQueue`) + Zmodem (`rz`/`sz`) banner.

use crate::app::AtelierApp;
use crate::views::pill;
use atelier_host_core::AppPaths;
use atelier_protocol::PermissionScope;
use atelier_vault::VaultManager;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use mod_ssh::{
    AuthMethod, BastionExpectEngine, BroadcastCoordinator, BroadcastTargetMeta, CpuSample,
    ExpectAction, ExpectContext, GatewayKind, GatewayProfile, HighlightColor, HighlightSet,
    HostAsset, LiveSshSession, LocalTerminalSession, RemoteEditHandle, SafetyCheckResult,
    SafetyGuard, ServerMetrics, SessionLogger, SftpEntry, SftpRemoteClient, SshAssetStore,
    SshAuthSecret, TerminalEmulator, TerminalSnapshot, TransferDirection, TransferQueue,
    TransferState, ZmodemTrigger, apply_highlight_set, builtin_highlight_sets, cpu_usage_pct,
    parse_df_root_pct, parse_portal_launch_uri, parse_proc_meminfo, parse_proc_net_dev,
    parse_proc_stat_line, parse_ssh_config, should_enable_monitor_probe,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, mpsc};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SftpViewMode {
    Hidden,
    Sidebar,
    DualPane,
}

#[derive(Debug, Clone)]
pub struct LocalFsEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct KnownHostsFile {
    #[serde(default)]
    fingerprints: BTreeMap<String, String>,
}

/// Pending high-risk or `prod`-broadcast command awaiting explicit user confirmation.
#[derive(Debug, Clone)]
pub struct PendingCommandConfirm {
    pub command: String,
    pub is_broadcast: bool,
    pub target_ids: Vec<String>,
    pub target_names: Vec<String>,
    pub reasons: Vec<String>,
    pub is_prod: bool,
}

pub(crate) enum RemoteSessionCommand {
    SendInput {
        data: String,
        mask_log: bool,
    },
    SupplyMfa(Zeroizing<String>),
    RunMonitorProbe,
    SftpListDir(String),
    SftpOpenEdit(String),
    SftpSaveEdit {
        handle: RemoteEditHandle,
        new_text: String,
    },
    SftpDownloadText {
        task_id: String,
        remote_path: String,
        local_dest: PathBuf,
    },
    Disconnect,
}

pub(crate) enum TerminalBackend {
    Local(LocalTerminalSession),
    Remote {
        emu: Arc<Mutex<TerminalEmulator>>,
        alive: Arc<AtomicBool>,
        bytes_received: Arc<AtomicUsize>,
        cmd_tx: mpsc::UnboundedSender<RemoteSessionCommand>,
    },
}

pub struct TerminalTab {
    pub id: String,
    pub title: String,
    pub env: String,
    pub is_4a_bastion: bool,
    pub shell_ready: bool,
    pub muted: bool,
    pub highlight_set_id: Option<String>,
    pub monitor_policy: Result<(), String>,
    pub metrics: ServerMetrics,
    pub mfa_prompt: Option<String>,
    pub status_text: String,
    pub fingerprint: Option<String>,
    pub log_path: Option<PathBuf>,
    pub dismissed_zmodem: Option<ZmodemTrigger>,
    pub(crate) backend: TerminalBackend,
}

impl TerminalTab {
    pub fn snapshot(&self) -> TerminalSnapshot {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.snapshot(),
            TerminalBackend::Remote { emu, .. } => {
                emu.lock()
                    .map(|e| e.snapshot())
                    .unwrap_or(TerminalSnapshot {
                        cols: 100,
                        rows: 26,
                        cursor_row: 0,
                        cursor_col: 0,
                        title: self.title.clone(),
                        cwd_osc7: None,
                        lines: Vec::new(),
                        last_zmodem: None,
                    })
            }
        }
    }

    pub fn is_alive(&self) -> bool {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.is_alive(),
            TerminalBackend::Remote { alive, .. } => alive.load(Ordering::Relaxed),
        }
    }

    pub fn bytes_received(&self) -> usize {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.bytes_received(),
            TerminalBackend::Remote { bytes_received, .. } => {
                bytes_received.load(Ordering::Relaxed)
            }
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self.backend, TerminalBackend::Remote { .. })
    }

    pub fn send_raw(&self, text: &str, mask_log: bool) -> Result<(), String> {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.write_input(text).map_err(|e| e.to_string()),
            TerminalBackend::Remote { cmd_tx, .. } => cmd_tx
                .send(RemoteSessionCommand::SendInput {
                    data: text.to_string(),
                    mask_log,
                })
                .map_err(|_| "远端 SSH 会话已断开".to_string()),
        }
    }

    pub fn close(&self) {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.kill(),
            TerminalBackend::Remote { cmd_tx, .. } => {
                let _ = cmd_tx.send(RemoteSessionCommand::Disconnect);
            }
        }
    }
}

pub enum SshAsyncEvent {
    SessionStatus {
        session_id: String,
        status: String,
        fingerprint: Option<String>,
        shell_ready: Option<bool>,
    },
    MfaPrompt {
        session_id: String,
        label: Option<String>,
    },
    MetricsUpdated {
        session_id: String,
        metrics: ServerMetrics,
    },
    SftpDirListed {
        session_id: String,
        path: String,
        entries: Result<Vec<SftpEntry>, String>,
    },
    SftpEditLoaded {
        session_id: String,
        result: Result<RemoteEditHandle, String>,
    },
    SftpEditSaved {
        session_id: String,
        remote_path: String,
        result: Result<(), String>,
    },
    TransferUpdated {
        task_id: String,
        transferred: u64,
        state: TransferState,
        error: Option<String>,
    },
}

pub struct SshViewState {
    pub assets_path: PathBuf,
    pub known_hosts_path: PathBuf,
    pub log_dir: PathBuf,
    pub store: SshAssetStore,
    pub selected_host_id: Option<String>,
    pub asset_filter_input: Entity<InputState>,

    // Quick add-host form & Portal URI bar
    pub add_host_open: bool,
    pub new_host_name_input: Entity<InputState>,
    pub new_host_group_input: Entity<InputState>,
    pub new_host_env: String,
    pub new_host_addr_input: Entity<InputState>,
    pub new_host_port_input: Entity<InputState>,
    pub new_host_user_input: Entity<InputState>,
    pub new_host_gateway_id: Option<String>,
    pub new_host_secret_id_input: Entity<InputState>,
    pub portal_uri_input: Entity<InputState>,

    // Terminal sessions & broadcast
    pub tabs: Vec<TerminalTab>,
    pub active_tab_id: Option<String>,
    pub broadcast: BroadcastCoordinator,
    pub highlight_sets: Vec<HighlightSet>,
    pub safety_guard: SafetyGuard,
    pub pending_confirm: Option<PendingCommandConfirm>,
    pub compose_input: Entity<InputState>,
    pub mfa_input: Entity<InputState>,
    pub status_msg: String,

    // SFTP & Zmodem state
    pub sftp_mode: SftpViewMode,
    pub sftp_follow_osc7: bool,
    pub local_sftp_dir: PathBuf,
    pub local_entries: Vec<LocalFsEntry>,
    pub remote_sftp_dir: String,
    pub remote_sftp_path_input: Entity<InputState>,
    pub remote_entries: Vec<SftpEntry>,
    pub sftp_busy: bool,
    pub sftp_status: String,
    pub remote_edit_handle: Option<RemoteEditHandle>,
    pub remote_edit_input: Entity<InputState>,
    pub transfer_queue: TransferQueue,
    pub last_osc7_followed: Option<String>,

    // Live PTY polling coordination (zero idle wakeups)
    pub last_local_bytes: usize,
    pub async_events: Arc<Mutex<Vec<SshAsyncEvent>>>,
    pub boot_local_spawned: bool,
    _subscriptions: Vec<Subscription>,
}

impl SshViewState {
    pub fn new(paths: &AppPaths, window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let assets_path = paths.data_dir.join("ssh_assets.toml");
        let known_hosts_path = paths.data_dir.join("ssh_known_hosts.json");
        let log_dir = paths.data_dir.join("ssh_logs");
        let store = SshAssetStore::load_or_starter(&assets_path)
            .unwrap_or_else(|_| SshAssetStore::starter_assets());
        let selected_host_id = store.hosts.first().map(|h| h.id.clone());

        let local_sftp_dir = user_home_dir().unwrap_or_else(|| paths.data_dir.clone());
        let local_entries = read_local_dir(&local_sftp_dir);

        let asset_filter_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("过滤主机 / 分组 / IP / 标签..."));
        let portal_uri_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("4A Portal URI：ssh:// 或 ugate://user:token@host:2222 ...")
        });
        let new_host_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("主机名称（如 prod-api-03）"));
        let new_host_group_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("dev/apps")
                .placeholder("分组路径（如 production/ugate-hz）")
        });
        let new_host_addr_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("目标 IP 或域名（如 10.20.30.50）"));
        let new_host_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("22")
                .placeholder("端口")
        });
        let new_host_user_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("ubuntu")
                .placeholder("登录账号")
        });
        let new_host_secret_id_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("可选 Vault Secret ID（按 SecretScope::Ssh 最小权限读取）")
        });
        let compose_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("Xshell 风格多行撰写栏：编辑或从知识库派发命令，确认后点击「发送到当前终端」或「广播到组员」...")
        });
        let mfa_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("输入 4A 短信 / 动态口令（绝不写入会话日志）...")
        });
        let remote_sftp_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("/")
                .placeholder("远端 SFTP 路径（支持 OSC 7 自动跟随）")
        });
        let remote_edit_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("在线编辑远程配置文件（< 5 MiB，回写前自动校验 mtime 乐观锁）...")
        });

        let sub_filter = cx.subscribe(&asset_filter_input, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });

        Self {
            assets_path,
            known_hosts_path,
            log_dir,
            store,
            selected_host_id,
            asset_filter_input,
            add_host_open: false,
            new_host_name_input,
            new_host_group_input,
            new_host_env: "dev".into(),
            new_host_addr_input,
            new_host_port_input,
            new_host_user_input,
            new_host_gateway_id: None,
            new_host_secret_id_input,
            portal_uri_input,
            tabs: Vec::new(),
            active_tab_id: None,
            broadcast: BroadcastCoordinator::default(),
            highlight_sets: builtin_highlight_sets(),
            safety_guard: SafetyGuard::default(),
            pending_confirm: None,
            compose_input,
            mfa_input,
            status_msg: "SSH & 4A 终端已就绪 · 支持真实本地 PTY、纯 Rust SSH2、4A Expect+TOTP 与 3 层广播护栏".into(),
            sftp_mode: SftpViewMode::Hidden,
            sftp_follow_osc7: true,
            local_sftp_dir,
            local_entries,
            remote_sftp_dir: "/".into(),
            remote_sftp_path_input,
            remote_entries: Vec::new(),
            sftp_busy: false,
            sftp_status: "连接任意 SSH 会话后可启用侧栏 / 双栏 SFTP 与远程配置安全编辑".into(),
            remote_edit_handle: None,
            remote_edit_input,
            transfer_queue: TransferQueue::default(),
            last_osc7_followed: None,
            last_local_bytes: 0,
            async_events: Arc::new(Mutex::new(Vec::new())),
            boot_local_spawned: false,
            _subscriptions: vec![sub_filter],
        }
    }

    pub fn ensure_default_local_session(&mut self) {
        if self.boot_local_spawned || !self.tabs.is_empty() {
            return;
        }
        self.boot_local_spawned = true;
        self.spawn_local_terminal();
    }

    /// Check whether any live terminal tab received new bytes since last frame; if so, wake UI.
    pub fn total_bytes_received(&self) -> usize {
        self.tabs.iter().map(TerminalTab::bytes_received).sum()
    }

    pub fn has_alive_sessions(&self) -> bool {
        self.tabs.iter().any(TerminalTab::is_alive)
    }

    pub fn active_tab(&self) -> Option<&TerminalTab> {
        let id = self.active_tab_id.as_deref()?;
        self.tabs.iter().find(|t| t.id == id)
    }

    pub fn active_tab_mut(&mut self) -> Option<&mut TerminalTab> {
        let id = self.active_tab_id.clone()?;
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub fn select_host_by_title(&mut self, title: &str) {
        if let Some(h) = self
            .store
            .hosts
            .iter()
            .find(|h| h.name == title || h.id == title || h.hostname == title)
        {
            self.selected_host_id = Some(h.id.clone());
            self.status_msg = format!("已从全局启动台定位 SSH 资产：{} ({})", h.name, h.hostname);
        }
    }

    /// Fill the Compose Bar with a Runbook or Quick Command — NEVER auto-sends Enter!
    pub fn fill_compose_bar(
        &mut self,
        command: &str,
        source_title: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.pending_confirm = None;
        let clean = command.trim_end_matches(['\r', '\n']).to_string();
        self.compose_input
            .update(cx, |i, cx| i.set_value(clean, window, cx));
        self.status_msg = format!(
            "已将「{source_title}」填入底部 Compose Bar（安全红线：绝不静默执行，请审阅后手动发送）"
        );
    }

    pub fn spawn_local_terminal(&mut self) {
        match LocalTerminalSession::spawn_default(104, 26) {
            Ok(sess) => {
                let id = sess.id.clone();
                let count = self
                    .tabs
                    .iter()
                    .filter(|t| matches!(t.backend, TerminalBackend::Local(_)))
                    .count()
                    + 1;
                let title = format!("{} #{count}", sess.title);
                self.broadcast.register_session(BroadcastTargetMeta {
                    session_id: id.clone(),
                    display_name: title.clone(),
                    env: "local".into(),
                    shell_ready: true,
                    muted: false,
                });
                self.tabs.push(TerminalTab {
                    id: id.clone(),
                    title: title.clone(),
                    env: "local".into(),
                    is_4a_bastion: false,
                    shell_ready: true,
                    muted: false,
                    highlight_set_id: Some("linux-sys".into()),
                    monitor_policy: Err("本地 Shell 会话（显示 OSC 7 路径与吞吐状态）".into()),
                    metrics: ServerMetrics::default(),
                    mfa_prompt: None,
                    status_text: "本地真实 PTY 运行中".into(),
                    fingerprint: None,
                    log_path: None,
                    dismissed_zmodem: None,
                    backend: TerminalBackend::Local(sess),
                });
                self.active_tab_id = Some(id);
                self.status_msg = format!("已启动真实本地终端：{title}");
            }
            Err(e) => {
                self.status_msg = format!("启动本地 PTY 失败: {e}");
            }
        }
    }

    pub fn close_tab(&mut self, tab_id: &str) {
        if let Some(pos) = self.tabs.iter().position(|t| t.id == tab_id) {
            let tab = self.tabs.remove(pos);
            tab.close();
            self.broadcast.unregister_session(tab_id);
            if self.active_tab_id.as_deref() == Some(tab_id) {
                self.active_tab_id = self.tabs.first().map(|t| t.id.clone());
            }
            self.status_msg = format!("已关闭终端会话：{}", tab.title);
        }
    }

    pub fn toggle_tab_muted(&mut self, tab_id: &str) {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.muted = !tab.muted;
            self.broadcast.set_muted(tab_id, tab.muted);
            self.status_msg = if tab.muted {
                format!("已将「{}」从多终端广播中静默隔离", tab.title)
            } else {
                format!("已恢复「{}」参与多终端广播", tab.title)
            };
        }
    }

    pub fn import_ssh_config(&mut self) {
        let Some(home) = user_home_dir() else {
            self.status_msg = "无法解析当前用户主目录，未找到 ~/.ssh/config".into();
            return;
        };
        let cfg_path = home.join(".ssh").join("config");
        if !cfg_path.exists() {
            self.status_msg = format!("未找到 {}（只读导入跳过）", cfg_path.display());
            return;
        }
        match std::fs::read_to_string(&cfg_path) {
            Ok(content) => {
                let added = merge_ssh_config_into_store(&mut self.store, &content);
                if added > 0 {
                    let _ = self.store.save(&self.assets_path);
                    self.status_msg = format!(
                        "已只读导入 ~/.ssh/config：新增 {added} 台主机并保存到 ssh_assets.toml"
                    );
                } else {
                    self.status_msg =
                        "已读取 ~/.ssh/config：所有主机均已存在或无非通配符条目".into();
                }
            }
            Err(e) => {
                self.status_msg = format!("读取 ~/.ssh/config 失败: {e}");
            }
        }
    }

    pub fn handle_portal_uri_launch(
        &mut self,
        vault: Arc<Mutex<VaultManager>>,
        wake: Arc<Notify>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let raw = self.portal_uri_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            self.status_msg = "请先粘贴 4A / Portal URI（如 ssh:// 或 ugate://）".into();
            return;
        }
        match parse_portal_launch_uri(&raw) {
            Ok(target) => {
                let host_id = format!(
                    "portal_{}_{}",
                    target.hostname.replace(['.', ':'], "_"),
                    target.port
                );
                let host = HostAsset {
                    id: host_id.clone(),
                    name: format!(
                        "{} ({}:{})",
                        target.scheme.to_uppercase(),
                        target.hostname,
                        target.port
                    ),
                    group: "portal/ephemeral".into(),
                    env: if target.hostname.contains("prod") || target.scheme == "ugate" {
                        "prod".into()
                    } else {
                        "dev".into()
                    },
                    tags: vec!["portal-uri".into(), target.scheme.clone()],
                    hostname: target.hostname.clone(),
                    port: target.port,
                    username: target.username.clone().unwrap_or_else(|| "root".into()),
                    auth_profile_id: None,
                    gateway_id: None,
                    target_ip: None,
                    target_account: None,
                    highlight_set: Some("linux-sys".into()),
                    auto_log: true,
                    enable_monitor: target.scheme != "ugate",
                    identity_file: None,
                };
                // Save host metadata (NEVER saving ephemeral_token to disk!)
                if !self.store.hosts.iter().any(|h| h.id == host_id) {
                    self.store.hosts.push(host.clone());
                    let _ = self.store.save(&self.assets_path);
                }
                self.selected_host_id = Some(host_id);
                // Clear URI input immediately so ephemeral token does not linger in UI state
                self.portal_uri_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                let ephemeral = target.ephemeral_token.map(Zeroizing::new);
                self.connect_host_asset(&host, ephemeral, vault, wake);
            }
            Err(e) => {
                self.status_msg = format!("Portal URI 解析失败: {e}");
            }
        }
    }

    pub fn add_host_from_form(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let name = self.new_host_name_input.read(cx).value().trim().to_string();
        let group = self
            .new_host_group_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let addr = self.new_host_addr_input.read(cx).value().trim().to_string();
        let port = self
            .new_host_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(22);
        let user = self.new_host_user_input.read(cx).value().trim().to_string();
        let secret_id = self
            .new_host_secret_id_input
            .read(cx)
            .value()
            .trim()
            .to_string();

        if name.is_empty() || addr.is_empty() {
            self.status_msg = "请填写主机名称和目标 IP/域名".into();
            return;
        }
        let id = format!("host_{}", uuid::Uuid::new_v4().simple());
        let auth_profile_id = if !secret_id.is_empty() {
            let ap_id = format!("auth_{}", &id[5..13]);
            self.store.auth_profiles.push(mod_ssh::AuthProfile {
                id: ap_id.clone(),
                name: format!("{name} Vault 凭据"),
                username: if user.is_empty() {
                    "root".into()
                } else {
                    user.clone()
                },
                method: AuthMethod::VaultPassword,
                secret_id: Some(secret_id),
                totp_secret_id: None,
            });
            Some(ap_id)
        } else {
            None
        };
        let is_4a = self
            .new_host_gateway_id
            .as_deref()
            .and_then(|gid| self.store.find_gateway(gid))
            .is_some_and(|g| g.kind == GatewayKind::Bastion4a);

        let host = HostAsset {
            id: id.clone(),
            name: name.clone(),
            group: if group.is_empty() {
                "default".into()
            } else {
                group
            },
            env: self.new_host_env.clone(),
            tags: if is_4a {
                vec!["4a".into()]
            } else {
                vec!["ssh".into()]
            },
            hostname: addr.clone(),
            port,
            username: if user.is_empty() { "root".into() } else { user },
            auth_profile_id,
            gateway_id: self.new_host_gateway_id.clone(),
            target_ip: if is_4a { Some(addr) } else { None },
            target_account: None,
            highlight_set: Some(if self.new_host_env == "prod" {
                "nginx-ops".into()
            } else {
                "linux-sys".into()
            }),
            auto_log: true,
            enable_monitor: !is_4a,
            identity_file: None,
        };
        self.store.hosts.push(host);
        let _ = self.store.save(&self.assets_path);
        self.selected_host_id = Some(id);
        self.add_host_open = false;
        self.new_host_name_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_addr_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_secret_id_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.status_msg = format!("已新增 SSH 主机「{name}」并保存到 ssh_assets.toml");
    }

    pub fn connect_host_by_id(
        &mut self,
        host_id: &str,
        vault: Arc<Mutex<VaultManager>>,
        wake: Arc<Notify>,
    ) {
        let Some(host) = self.store.hosts.iter().find(|h| h.id == host_id).cloned() else {
            self.status_msg = format!("未找到主机资产: {host_id}");
            return;
        };
        self.selected_host_id = Some(host.id.clone());
        self.connect_host_asset(&host, None, vault, wake);
    }

    fn connect_host_asset(
        &mut self,
        host: &HostAsset,
        ephemeral_token: Option<Zeroizing<String>>,
        vault: Arc<Mutex<VaultManager>>,
        wake: Arc<Notify>,
    ) {
        let gateway = host
            .gateway_id
            .as_deref()
            .and_then(|gid| self.store.find_gateway(gid))
            .cloned();
        let is_4a = gateway
            .as_ref()
            .is_some_and(|g| g.kind == GatewayKind::Bastion4a);
        let monitor_policy = should_enable_monitor_probe(host, gateway.as_ref());

        // Resolve SSH auth strictly via Vault (SecretScope::Ssh) or local identity file
        let auth_profile = host
            .auth_profile_id
            .as_deref()
            .or_else(|| gateway.as_ref().and_then(|g| g.auth_profile_id.as_deref()))
            .and_then(|aid| self.store.find_auth(aid))
            .cloned();

        let (auth_secret, expect_ctx) = match resolve_ssh_auth_and_expect(
            host,
            gateway.as_ref(),
            auth_profile.as_ref(),
            ephemeral_token,
            &vault,
        ) {
            Ok(pair) => pair,
            Err(msg) => {
                self.status_msg = msg;
                return;
            }
        };

        let session_id = uuid::Uuid::new_v4().to_string();
        let emu = Arc::new(Mutex::new(TerminalEmulator::new(104, 26)));
        let alive = Arc::new(AtomicBool::new(true));
        let bytes_received = Arc::new(AtomicUsize::new(0));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<RemoteSessionCommand>();

        let initial_shell_ready = !gateway.as_ref().is_some_and(|g| !g.expect_steps.is_empty());

        let log_result = SessionLogger::open(&self.log_dir, &host.name, host.auto_log).ok();
        let log_path = log_result.as_ref().map(|l| l.path().to_path_buf());

        let mut init_metrics = ServerMetrics::default();
        if let Err(reason) = &monitor_policy {
            init_metrics.probe_disabled_reason = Some(reason.clone());
        }

        self.broadcast.register_session(BroadcastTargetMeta {
            session_id: session_id.clone(),
            display_name: host.name.clone(),
            env: host.env.clone(),
            shell_ready: initial_shell_ready,
            muted: false,
        });

        self.tabs.push(TerminalTab {
            id: session_id.clone(),
            title: host.name.clone(),
            env: host.env.clone(),
            is_4a_bastion: is_4a,
            shell_ready: initial_shell_ready,
            muted: false,
            highlight_set_id: host
                .highlight_set
                .clone()
                .or_else(|| Some("linux-sys".into())),
            monitor_policy: monitor_policy.clone(),
            metrics: init_metrics,
            mfa_prompt: None,
            status_text: if is_4a {
                "正在连接 4A UGate 网关（Expect 自动穿透待命）...".into()
            } else {
                format!(
                    "正在通过 russh 连接 {}@{}:{}...",
                    host.username, host.hostname, host.port
                )
            },
            fingerprint: None,
            log_path,
            dismissed_zmodem: None,
            backend: TerminalBackend::Remote {
                emu: emu.clone(),
                alive: alive.clone(),
                bytes_received: bytes_received.clone(),
                cmd_tx,
            },
        });
        self.active_tab_id = Some(session_id.clone());
        self.status_msg = format!("正在建立纯 Rust SSH2 会话：{}", host.name);

        let host_clone = host.clone();
        let gateway_clone = gateway.clone();
        let known_hosts_path = self.known_hosts_path.clone();
        let events = self.async_events.clone();
        let sid = session_id.clone();

        std::thread::Builder::new()
            .name(format!("atelier-ssh-{}", &sid[..8]))
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    alive.store(false, Ordering::Relaxed);
                    return;
                };

                rt.block_on(async move {
                    let target_key = if let Some(gw) = &gateway_clone {
                        format!("{}:{}", gw.hostname, gw.port)
                    } else {
                        format!("{}:{}", host_clone.hostname, host_clone.port)
                    };
                    let expected_fp = load_known_host_fp(&known_hosts_path, &target_key);

                    if let Ok(mut g) = emu.lock() {
                        let banner = format!(
                            "\x1b[36m[Atelier SSH]\x1b[0m Connecting to {} (legacy_algos={}, 4A={})...\r\n",
                            target_key,
                            gateway_clone.as_ref().is_some_and(|g| g.legacy_algorithms),
                            is_4a
                        );
                        g.feed_bytes(banner.as_bytes());
                        bytes_received.fetch_add(banner.len(), Ordering::Relaxed);
                    }
                    wake.notify_waiters();

                    let session = match LiveSshSession::connect_host(
                        &host_clone,
                        gateway_clone.as_ref(),
                        auth_secret,
                        expected_fp.clone(),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            let err_line = format!("\r\n\x1b[31m[SSH Error]\x1b[0m {e}\r\n");
                            if let Ok(mut g) = emu.lock() {
                                g.feed_bytes(err_line.as_bytes());
                            }
                            bytes_received.fetch_add(err_line.len(), Ordering::Relaxed);
                            alive.store(false, Ordering::Relaxed);
                            push_event(
                                &events,
                                SshAsyncEvent::SessionStatus {
                                    session_id: sid.clone(),
                                    status: format!("连接失败: {e}"),
                                    fingerprint: None,
                                    shell_ready: Some(false),
                                },
                                &wake,
                            );
                            return;
                        }
                    };

                    if expected_fp.is_none()
                        && let Some(fp) = &session.observed_fingerprint
                    {
                        save_known_host_fp(&known_hosts_path, &target_key, fp);
                    }

                    let handle = session.handle();
                    let mut channel = match handle.channel_open_session().await {
                        Ok(ch) => ch,
                        Err(e) => {
                            alive.store(false, Ordering::Relaxed);
                            push_event(
                                &events,
                                SshAsyncEvent::SessionStatus {
                                    session_id: sid.clone(),
                                    status: format!("打开 SSH Channel 失败: {e}"),
                                    fingerprint: session.observed_fingerprint.clone(),
                                    shell_ready: Some(false),
                                },
                                &wake,
                            );
                            return;
                        }
                    };

                    let _ = channel
                        .request_pty(false, "xterm-256color", 104, 26, 0, 0, &[])
                        .await;
                    if let Err(e) = channel.request_shell(true).await {
                        alive.store(false, Ordering::Relaxed);
                        push_event(
                            &events,
                            SshAsyncEvent::SessionStatus {
                                session_id: sid.clone(),
                                status: format!("请求交互 Shell 失败: {e}"),
                                fingerprint: session.observed_fingerprint.clone(),
                                shell_ready: Some(false),
                            },
                            &wake,
                        );
                        return;
                    }

                    let mut expect_engine = gateway_clone
                        .as_ref()
                        .filter(|g| !g.expect_steps.is_empty())
                        .and_then(|g| BastionExpectEngine::new(g.expect_steps.clone()).ok());
                    let ready_now = expect_engine.as_ref().is_none_or(|e| e.is_shell_ready());

                    push_event(
                        &events,
                        SshAsyncEvent::SessionStatus {
                            session_id: sid.clone(),
                            status: if ready_now {
                                format!("已连接 {}", session.host_port)
                            } else {
                                format!("已连接 {} · 4A Expect 自动穿透中...", session.host_port)
                            },
                            fingerprint: session.observed_fingerprint.clone(),
                            shell_ready: Some(ready_now),
                        },
                        &wake,
                    );

                    let mut sftp_client: Option<SftpRemoteClient> = None;
                    let mut prev_cpu: Option<CpuSample> = None;

                    loop {
                        tokio::select! {
                            msg = channel.wait() => {
                                match msg {
                                    Some(russh::ChannelMsg::Data { data })
                                    | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                                        let slice: &[u8] = &data;
                                        if let Ok(mut g) = emu.lock() {
                                            g.feed_bytes(slice);
                                        }
                                        bytes_received.fetch_add(slice.len(), Ordering::Relaxed);
                                        let text = String::from_utf8_lossy(slice);
                                        if let Some(logger) = &log_result {
                                            let _ = logger.append_output(&text);
                                        }
                                        if let Some(engine) = expect_engine.as_mut()
                                            && !engine.is_shell_ready()
                                            && let Ok(action) = engine.feed(&text, &expect_ctx)
                                        {
                                            match action {
                                                ExpectAction::Send { payload, mask_log, shell_ready_after } => {
                                                    let _ = channel.data(payload.as_bytes()).await;
                                                    if let Some(logger) = &log_result {
                                                        let _ = logger.append_input(&payload, mask_log);
                                                    }
                                                    if shell_ready_after {
                                                        push_event(
                                                            &events,
                                                            SshAsyncEvent::SessionStatus {
                                                                session_id: sid.clone(),
                                                                status: format!("4A 穿透完成 · ShellReady ({})", host_clone.hostname),
                                                                fingerprint: session.observed_fingerprint.clone(),
                                                                shell_ready: Some(true),
                                                            },
                                                            &wake,
                                                        );
                                                    }
                                                }
                                                ExpectAction::RequestMfaPrompt { label } => {
                                                    push_event(
                                                        &events,
                                                        SshAsyncEvent::MfaPrompt {
                                                            session_id: sid.clone(),
                                                            label: Some(label),
                                                        },
                                                        &wake,
                                                    );
                                                }
                                                ExpectAction::ShellReady => {
                                                    push_event(
                                                        &events,
                                                        SshAsyncEvent::SessionStatus {
                                                            session_id: sid.clone(),
                                                            status: format!("4A 穿透完成 · ShellReady ({})", host_clone.hostname),
                                                            fingerprint: session.observed_fingerprint.clone(),
                                                            shell_ready: Some(true),
                                                        },
                                                        &wake,
                                                    );
                                                }
                                                ExpectAction::WaitMore => {}
                                            }
                                        }
                                        wake.notify_waiters();
                                    }
                                    Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            cmd = cmd_rx.recv() => {
                                match cmd {
                                    Some(RemoteSessionCommand::SendInput { data, mask_log }) => {
                                        let _ = channel.data(data.as_bytes()).await;
                                        if let Some(logger) = &log_result {
                                            let _ = logger.append_input(&data, mask_log);
                                        }
                                    }
                                    Some(RemoteSessionCommand::SupplyMfa(code)) => {
                                        if let Some(engine) = expect_engine.as_mut()
                                            && let Ok(ExpectAction::Send { payload, shell_ready_after, .. }) =
                                                engine.supply_mfa_response(code.as_str(), &expect_ctx)
                                        {
                                            let _ = channel.data(payload.as_bytes()).await;
                                            if let Some(logger) = &log_result {
                                                let _ = logger.append_input(&payload, true);
                                            }
                                            push_event(
                                                &events,
                                                SshAsyncEvent::MfaPrompt {
                                                    session_id: sid.clone(),
                                                    label: None,
                                                },
                                                &wake,
                                            );
                                            if shell_ready_after {
                                                push_event(
                                                    &events,
                                                    SshAsyncEvent::SessionStatus {
                                                        session_id: sid.clone(),
                                                        status: format!("4A MFA 验证通过 · ShellReady ({})", host_clone.hostname),
                                                        fingerprint: session.observed_fingerprint.clone(),
                                                        shell_ready: Some(true),
                                                    },
                                                    &wake,
                                                );
                                            }
                                        }
                                    }
                                    Some(RemoteSessionCommand::RunMonitorProbe) => {
                                        if should_enable_monitor_probe(
                                            &host_clone,
                                            gateway_clone.as_ref(),
                                        )
                                        .is_ok()
                                            && let Ok(metrics) =
                                                run_remote_proc_probe(&handle, &mut prev_cpu).await
                                        {
                                            push_event(
                                                &events,
                                                SshAsyncEvent::MetricsUpdated {
                                                    session_id: sid.clone(),
                                                    metrics,
                                                },
                                                &wake,
                                            );
                                        }
                                    }
                                    Some(RemoteSessionCommand::SftpListDir(path)) => {
                                        let res = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client.list_dir(&path).await.map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpDirListed {
                                                session_id: sid.clone(),
                                                path,
                                                entries: res,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::SftpOpenEdit(path)) => {
                                        let res = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client.open_text_for_edit(&path).await.map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpEditLoaded {
                                                session_id: sid.clone(),
                                                result: res,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::SftpSaveEdit { handle: edit_handle, new_text }) => {
                                        let remote_path = edit_handle.remote_path.clone();
                                        let res = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client
                                                .save_edited_text(&edit_handle, &new_text)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpEditSaved {
                                                session_id: sid.clone(),
                                                remote_path,
                                                result: res,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::SftpDownloadText { task_id, remote_path, local_dest }) => {
                                        push_event(
                                            &events,
                                            SshAsyncEvent::TransferUpdated {
                                                task_id: task_id.clone(),
                                                transferred: 0,
                                                state: TransferState::Running,
                                                error: None,
                                            },
                                            &wake,
                                        );
                                        let outcome = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => match client.open_text_for_edit(&remote_path).await {
                                                Ok(h) => {
                                                    let bytes = h.content.len() as u64;
                                                    match std::fs::write(&local_dest, h.content.as_bytes()) {
                                                        Ok(()) => Ok(bytes),
                                                        Err(e) => Err(e.to_string()),
                                                    }
                                                }
                                                Err(e) => Err(e.to_string()),
                                            },
                                            Err(e) => Err(e),
                                        };
                                        match outcome {
                                            Ok(bytes) => push_event(
                                                &events,
                                                SshAsyncEvent::TransferUpdated {
                                                    task_id,
                                                    transferred: bytes,
                                                    state: TransferState::Completed,
                                                    error: None,
                                                },
                                                &wake,
                                            ),
                                            Err(err) => push_event(
                                                &events,
                                                SshAsyncEvent::TransferUpdated {
                                                    task_id,
                                                    transferred: 0,
                                                    state: TransferState::Failed,
                                                    error: Some(err),
                                                },
                                                &wake,
                                            ),
                                        }
                                    }
                                    Some(RemoteSessionCommand::Disconnect) | None => {
                                        let _ = channel.eof().await;
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    alive.store(false, Ordering::Relaxed);
                    push_event(
                        &events,
                        SshAsyncEvent::SessionStatus {
                            session_id: sid,
                            status: "SSH 会话已关闭".into(),
                            fingerprint: session.observed_fingerprint,
                            shell_ready: Some(false),
                        },
                        &wake,
                    );
                });
            })
            .ok();
    }

    pub fn submit_mfa_code(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let code = Zeroizing::new(self.mfa_input.read(cx).value().trim().to_string());
        if code.is_empty() {
            return;
        }
        self.mfa_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        if let Some(tab) = self.active_tab_mut()
            && let TerminalBackend::Remote { cmd_tx, .. } = &tab.backend
        {
            let _ = cmd_tx.send(RemoteSessionCommand::SupplyMfa(code));
            tab.mfa_prompt = None;
            self.status_msg = "已向 4A 堡垒机提交动态验证码（未写入会话日志）".into();
        }
    }

    /// Evaluate SafetyGuard + BroadcastCoordinator before dispatching command from Compose Bar.
    pub fn request_dispatch_compose(
        &mut self,
        is_broadcast: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let cmd = self
            .compose_input
            .read(cx)
            .value()
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if cmd.trim().is_empty() {
            self.status_msg = "Compose Bar 为空，请输入命令后再发送".into();
            return;
        }
        let outcome = self.evaluate_dispatch(&cmd, is_broadcast);
        match outcome {
            DispatchDecision::Error(msg) => {
                self.status_msg = msg;
            }
            DispatchDecision::NeedsConfirm(pending) => {
                self.status_msg = format!(
                    "已拦截待确认命令（影响 {} 个会话），请在下方红色确认栏明确放行",
                    pending.target_names.len()
                );
                self.pending_confirm = Some(pending);
            }
            DispatchDecision::SendNow {
                target_ids,
                target_names,
            } => {
                self.execute_command_on_targets(&cmd, &target_ids, &target_names);
                self.compose_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            }
        }
    }

    pub fn confirm_pending_dispatch(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let Some(pending) = self.pending_confirm.take() else {
            return;
        };
        self.execute_command_on_targets(
            &pending.command,
            &pending.target_ids,
            &pending.target_names,
        );
        self.compose_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn cancel_pending_dispatch(&mut self) {
        self.pending_confirm = None;
        self.status_msg = "已取消高危/生产命令执行".into();
    }

    pub fn evaluate_dispatch(&self, cmd: &str, is_broadcast: bool) -> DispatchDecision {
        if is_broadcast {
            if !self.broadcast.is_enabled() {
                return DispatchDecision::Error("多终端同步广播当前未开启".into());
            }
            let plan = self.broadcast.plan_dispatch();
            if plan.active_targets.is_empty() {
                return DispatchDecision::Error(format!(
                    "无可用广播目标（跳过 4A 未就绪 {} 个，静默 {} 个）",
                    plan.skipped_not_ready.len(),
                    plan.skipped_muted.len()
                ));
            }
            let mut reasons = Vec::new();
            let mut is_prod = plan.requires_prod_confirm;
            if plan.requires_prod_confirm {
                reasons.push(format!(
                    "[生产环境广播护栏] 将同步影响 {} 台 prod 主机：{}",
                    plan.affected_prod_names.len(),
                    plan.affected_prod_names.join(", ")
                ));
            }
            for target in &plan.active_targets {
                if let SafetyCheckResult::NeedsConfirmation {
                    reason, is_prod: p, ..
                } = self.safety_guard.check_command(cmd, &target.env)
                {
                    if p {
                        is_prod = true;
                    }
                    if !reasons.contains(&reason) {
                        reasons.push(reason);
                    }
                }
            }
            let target_ids: Vec<String> = plan
                .active_targets
                .iter()
                .map(|t| t.session_id.clone())
                .collect();
            let target_names: Vec<String> = plan
                .active_targets
                .iter()
                .map(|t| t.display_name.clone())
                .collect();
            if !reasons.is_empty() {
                DispatchDecision::NeedsConfirm(PendingCommandConfirm {
                    command: cmd.to_string(),
                    is_broadcast: true,
                    target_ids,
                    target_names,
                    reasons,
                    is_prod,
                })
            } else {
                DispatchDecision::SendNow {
                    target_ids,
                    target_names,
                }
            }
        } else {
            let Some(tab) = self.active_tab() else {
                return DispatchDecision::Error(
                    "当前无活跃终端会话，请先点击「+ 本地终端」或连接主机".into(),
                );
            };
            match self.safety_guard.check_command(cmd, &tab.env) {
                SafetyCheckResult::NeedsConfirmation {
                    reason, is_prod, ..
                } => DispatchDecision::NeedsConfirm(PendingCommandConfirm {
                    command: cmd.to_string(),
                    is_broadcast: false,
                    target_ids: vec![tab.id.clone()],
                    target_names: vec![tab.title.clone()],
                    reasons: vec![reason],
                    is_prod,
                }),
                SafetyCheckResult::Safe => DispatchDecision::SendNow {
                    target_ids: vec![tab.id.clone()],
                    target_names: vec![tab.title.clone()],
                },
            }
        }
    }

    fn execute_command_on_targets(
        &mut self,
        cmd: &str,
        target_ids: &[String],
        target_names: &[String],
    ) {
        let payload = format!("{cmd}\r");
        let mut ok_count = 0usize;
        for id in target_ids {
            if let Some(tab) = self.tabs.iter().find(|t| &t.id == id)
                && tab.send_raw(&payload, false).is_ok()
            {
                ok_count += 1;
            }
        }
        self.status_msg = format!(
            "已发送命令到 {ok_count}/{} 个终端 [{}]",
            target_ids.len(),
            target_names.join(", ")
        );
    }

    pub fn send_control_to_active(&mut self, seq: &str, label: &str) {
        if let Some(tab) = self.active_tab() {
            match tab.send_raw(seq, false) {
                Ok(()) => self.status_msg = format!("已发送 {label} 到 {}", tab.title),
                Err(e) => self.status_msg = format!("发送失败: {e}"),
            }
        }
    }

    pub fn trigger_monitor_probe(&mut self) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        if let Err(reason) = &tab.monitor_policy {
            self.status_msg = reason.clone();
            return;
        }
        if let TerminalBackend::Remote { cmd_tx, .. } = &tab.backend {
            let _ = cmd_tx.send(RemoteSessionCommand::RunMonitorProbe);
            self.status_msg = format!("已触发 {} 的低频 /proc 状态探针", tab.title);
        }
    }

    pub fn trigger_sftp_list(&mut self, remote_dir: String) {
        let tx = match self.active_tab() {
            Some(tab) => match &tab.backend {
                TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
                TerminalBackend::Local(_) => {
                    self.sftp_status =
                        "当前为本地 PTY 会话；连接任意 SSH 主机即可启用远程 SFTP".into();
                    return;
                }
            },
            None => {
                self.sftp_status = "无活跃 SSH 会话".into();
                return;
            }
        };
        if let Some(cmd_tx) = tx {
            self.sftp_busy = true;
            self.remote_sftp_dir = remote_dir.clone();
            let _ = cmd_tx.send(RemoteSessionCommand::SftpListDir(remote_dir));
        }
    }

    pub fn trigger_sftp_open_edit(&mut self, remote_path: String) {
        let tx = self.active_tab().and_then(|tab| match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        });
        if let Some(cmd_tx) = tx {
            self.sftp_busy = true;
            self.sftp_status = format!("正在读取远程文件 {remote_path} (< 5 MiB 护栏)...");
            let _ = cmd_tx.send(RemoteSessionCommand::SftpOpenEdit(remote_path));
        }
    }

    pub fn trigger_sftp_save_edit(&mut self, cx: &mut Context<AtelierApp>) {
        let Some(handle) = self.remote_edit_handle.clone() else {
            return;
        };
        let new_text = self.remote_edit_input.read(cx).value().to_string();
        let tx = self.active_tab().and_then(|tab| match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        });
        if let Some(cmd_tx) = tx {
            self.sftp_busy = true;
            self.sftp_status = format!(
                "正在安全回写 {}（校验 mtime={}）...",
                handle.remote_path, handle.original_mtime_unix
            );
            let _ = cmd_tx.send(RemoteSessionCommand::SftpSaveEdit { handle, new_text });
        }
    }

    pub fn trigger_sftp_download(&mut self, entry: &SftpEntry) {
        let tx = self.active_tab().and_then(|tab| match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        });
        if let Some(cmd_tx) = tx {
            let local_dest = self.local_sftp_dir.join(&entry.name);
            let task_id = self.transfer_queue.enqueue(
                TransferDirection::Download,
                local_dest.clone(),
                entry.path.clone(),
                entry.size_bytes,
            );
            let _ = cmd_tx.send(RemoteSessionCommand::SftpDownloadText {
                task_id,
                remote_path: entry.path.clone(),
                local_dest,
            });
            self.sftp_status = format!("已加入下载队列：{}", entry.name);
        }
    }

    pub fn navigate_local_sftp(&mut self, dir: PathBuf) {
        if dir.is_dir() {
            self.local_entries = read_local_dir(&dir);
            self.local_sftp_dir = dir;
        }
    }

    pub fn drain_async_events(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let events: Vec<SshAsyncEvent> = self
            .async_events
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default();

        for ev in events {
            match ev {
                SshAsyncEvent::SessionStatus {
                    session_id,
                    status,
                    fingerprint,
                    shell_ready,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == session_id) {
                        tab.status_text = status.clone();
                        if fingerprint.is_some() {
                            tab.fingerprint = fingerprint;
                        }
                        if let Some(ready) = shell_ready {
                            tab.shell_ready = ready;
                            self.broadcast.set_shell_ready(&session_id, ready);
                        }
                    }
                    self.status_msg = status;
                }
                SshAsyncEvent::MfaPrompt { session_id, label } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == session_id) {
                        tab.mfa_prompt = label.clone();
                    }
                    if let Some(l) = label {
                        self.status_msg = format!("4A 堡垒机请求交互认证：{l}");
                    }
                }
                SshAsyncEvent::MetricsUpdated {
                    session_id,
                    metrics,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == session_id) {
                        tab.metrics = metrics;
                    }
                }
                SshAsyncEvent::SftpDirListed {
                    session_id,
                    path,
                    entries,
                } => {
                    if self.active_tab_id.as_deref() == Some(session_id.as_str()) {
                        self.sftp_busy = false;
                        match entries {
                            Ok(list) => {
                                self.remote_sftp_dir = path.clone();
                                self.remote_sftp_path_input
                                    .update(cx, |i, cx| i.set_value(path.clone(), window, cx));
                                self.sftp_status = format!("SFTP 目录 {path}（{} 项）", list.len());
                                self.remote_entries = list;
                            }
                            Err(e) => {
                                self.sftp_status = format!("SFTP 列目录失败: {e}");
                            }
                        }
                    }
                }
                SshAsyncEvent::SftpEditLoaded { session_id, result } => {
                    if self.active_tab_id.as_deref() == Some(session_id.as_str()) {
                        self.sftp_busy = false;
                        match result {
                            Ok(handle) => {
                                self.sftp_status = format!(
                                    "已打开远程配置 {}（{} B · mtime={}）",
                                    handle.remote_path,
                                    handle.size_bytes,
                                    handle.original_mtime_unix
                                );
                                let text = handle.content.clone();
                                self.remote_edit_input
                                    .update(cx, |i, cx| i.set_value(text, window, cx));
                                self.remote_edit_handle = Some(handle);
                            }
                            Err(e) => {
                                self.sftp_status = format!("打开远程文件失败: {e}");
                            }
                        }
                    }
                }
                SshAsyncEvent::SftpEditSaved {
                    session_id,
                    remote_path,
                    result,
                } => {
                    if self.active_tab_id.as_deref() == Some(session_id.as_str()) {
                        self.sftp_busy = false;
                        match result {
                            Ok(()) => {
                                self.sftp_status =
                                    format!("已通过 mtime 乐观锁校验并原子回写 {remote_path}");
                                self.remote_edit_handle = None;
                            }
                            Err(e) => {
                                self.sftp_status = format!("安全回写被拒绝: {e}");
                            }
                        }
                    }
                }
                SshAsyncEvent::TransferUpdated {
                    task_id,
                    transferred,
                    state,
                    error,
                } => {
                    self.transfer_queue
                        .update_progress(&task_id, transferred, state);
                    if let Some(err) = error
                        && let Some(t) = self
                            .transfer_queue
                            .tasks
                            .iter_mut()
                            .find(|t| t.id == task_id)
                    {
                        t.error = Some(err);
                    }
                    if state == TransferState::Completed {
                        self.local_entries = read_local_dir(&self.local_sftp_dir);
                    }
                }
            }
        }

        // Sync OSC 7 CWD follow for SFTP sidebar
        if self.sftp_mode != SftpViewMode::Hidden
            && self.sftp_follow_osc7
            && let Some(tab) = self.active_tab()
            && tab.is_remote()
        {
            let snap = tab.snapshot();
            if let Some(cwd) = snap.cwd_osc7
                && self.last_osc7_followed.as_deref() != Some(cwd.as_str())
            {
                self.last_osc7_followed = Some(cwd.clone());
                self.trigger_sftp_list(cwd);
            }
        }
    }
}

#[derive(Debug)]
pub enum DispatchDecision {
    Error(String),
    NeedsConfirm(PendingCommandConfirm),
    SendNow {
        target_ids: Vec<String>,
        target_names: Vec<String>,
    },
}

fn push_event(events: &Arc<Mutex<Vec<SshAsyncEvent>>>, ev: SshAsyncEvent, wake: &Arc<Notify>) {
    if let Ok(mut q) = events.lock() {
        q.push(ev);
    }
    wake.notify_waiters();
}

async fn ensure_sftp<'a>(
    handle: &Arc<russh::client::Handle<mod_ssh::ssh_client::AtelierSshHandler>>,
    slot: &'a mut Option<SftpRemoteClient>,
) -> Result<&'a SftpRemoteClient, String> {
    if slot.is_none() {
        let ch = handle
            .channel_open_session()
            .await
            .map_err(|e| format!("打开 SFTP Channel 失败: {e}"))?;
        ch.request_subsystem(true, "sftp")
            .await
            .map_err(|e| format!("远端未启用 SFTP 子系统（4A 场景可改用 Zmodem rz/sz）: {e}"))?;
        let client = SftpRemoteClient::from_stream(ch.into_stream())
            .await
            .map_err(|e| format!("初始化 SFTP 会话失败: {e}"))?;
        *slot = Some(client);
    }
    slot.as_ref().ok_or_else(|| "SFTP 客户端不可用".to_string())
}

async fn run_remote_proc_probe(
    handle: &Arc<russh::client::Handle<mod_ssh::ssh_client::AtelierSshHandler>>,
    prev_cpu: &mut Option<CpuSample>,
) -> Result<ServerMetrics, String> {
    let mut ch = handle
        .channel_open_session()
        .await
        .map_err(|e| e.to_string())?;
    ch.exec(
        true,
        "head -n 1 /proc/stat; echo '===MEM==='; grep -E '^(MemTotal|MemAvailable|MemFree):' /proc/meminfo; echo '===DF==='; df -P /; echo '===NET==='; cat /proc/net/dev",
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while let Some(msg) = ch.wait().await {
        match msg {
            russh::ChannelMsg::Data { data } => out.extend_from_slice(&data),
            russh::ChannelMsg::Eof | russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
    let text = String::from_utf8_lossy(&out);
    let mut parts = text.split("===MEM===");
    let stat_part = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    let mut parts2 = rest.split("===DF===");
    let mem_part = parts2.next().unwrap_or("");
    let rest2 = parts2.next().unwrap_or("");
    let mut parts3 = rest2.split("===NET===");
    let df_part = parts3.next().unwrap_or("");
    let net_part = parts3.next().unwrap_or("");

    let mut metrics = ServerMetrics::default();
    if let Some(curr) = parse_proc_stat_line(stat_part) {
        if let Some(prev) = *prev_cpu {
            metrics.cpu_pct = cpu_usage_pct(prev, curr);
        }
        *prev_cpu = Some(curr);
    }
    let (mem_used_mb, mem_total_mb) = parse_proc_meminfo(mem_part);
    metrics.mem_used_mb = mem_used_mb;
    metrics.mem_total_mb = mem_total_mb;
    metrics.disk_root_pct = parse_df_root_pct(df_part);
    let (rx, tx) = parse_proc_net_dev(net_part);
    metrics.net_rx_bytes = rx;
    metrics.net_tx_bytes = tx;
    Ok(metrics)
}

fn resolve_ssh_auth_and_expect(
    host: &HostAsset,
    gateway: Option<&GatewayProfile>,
    auth_profile: Option<&mod_ssh::AuthProfile>,
    ephemeral_token: Option<Zeroizing<String>>,
    vault: &Arc<Mutex<VaultManager>>,
) -> Result<(SshAuthSecret, ExpectContext), String> {
    let mut ctx = ExpectContext {
        portal_user: auth_profile
            .map(|a| a.username.clone())
            .unwrap_or_else(|| host.username.clone()),
        target_ip: host
            .target_ip
            .clone()
            .unwrap_or_else(|| host.hostname.clone()),
        target_account: host
            .target_account
            .clone()
            .unwrap_or_else(|| host.username.clone()),
        vault_secrets: HashMap::new(),
        totp_secrets: HashMap::new(),
        fixed_totp_override: None,
    };

    // Load TOTP seed strictly via PermissionScope::VaultSsh if configured
    if let Some(ap) = auth_profile
        && let Some(totp_id) = &ap.totp_secret_id
        && let Ok(mut v) = vault.lock()
        && let Ok(sec) = v.get_secret_for_module(totp_id, &[PermissionScope::VaultSsh])
    {
        ctx.totp_secrets
            .insert(totp_id.clone(), sec.expose().to_string());
    }

    if let Some(gw) = gateway {
        for step in &gw.expect_steps {
            for id in extract_placeholder_ids(&step.send, "totp:") {
                if !ctx.totp_secrets.contains_key(&id)
                    && let Ok(mut v) = vault.lock()
                    && let Ok(sec) = v.get_secret_for_module(&id, &[PermissionScope::VaultSsh])
                {
                    ctx.totp_secrets.insert(id, sec.expose().to_string());
                }
            }
            for id in extract_placeholder_ids(&step.send, "vault:") {
                if !ctx.vault_secrets.contains_key(&id)
                    && let Ok(mut v) = vault.lock()
                    && let Ok(sec) = v.get_secret_for_module(&id, &[PermissionScope::VaultSsh])
                {
                    ctx.vault_secrets.insert(id, sec.expose().to_string());
                }
            }
        }
    }

    if let Some(tok) = ephemeral_token {
        return Ok((SshAuthSecret::Password(tok), ctx));
    }

    if let Some(ap) = auth_profile {
        match ap.method {
            AuthMethod::VaultPassword => {
                let sec_id = ap
                    .secret_id
                    .as_deref()
                    .ok_or_else(|| "认证配置缺少 Vault Secret ID".to_string())?;
                let mut guard = vault.lock().map_err(|_| "Vault 锁异常".to_string())?;
                if guard.is_locked() {
                    return Err(format!(
                        "连接「{}」前请先在「安全与系统 -> Vault 凭据库」解锁 Vault（需按 SecretScope::Ssh 读取 {sec_id}）",
                        host.name
                    ));
                }
                let secret = guard
                    .get_secret_for_module(sec_id, &[PermissionScope::VaultSsh])
                    .map_err(|e| {
                        format!(
                            "读取 Vault SSH 凭据 {sec_id} 失败（请确认已存入且 Scope=SSH）: {e}"
                        )
                    })?;
                return Ok((
                    SshAuthSecret::Password(Zeroizing::new(secret.expose().to_string())),
                    ctx,
                ));
            }
            AuthMethod::VaultKey => {
                let sec_id = ap
                    .secret_id
                    .as_deref()
                    .ok_or_else(|| "私钥认证缺少 Vault Secret ID".to_string())?;
                let mut guard = vault.lock().map_err(|_| "Vault 锁异常".to_string())?;
                if guard.is_locked() {
                    return Err(format!(
                        "连接「{}」前请先解锁 Vault 以按最小权限读取私钥 {sec_id}",
                        host.name
                    ));
                }
                let secret = guard
                    .get_secret_for_module(sec_id, &[PermissionScope::VaultSsh])
                    .map_err(|e| format!("读取 Vault SSH 私钥 {sec_id} 失败: {e}"))?;
                return Ok((
                    SshAuthSecret::PrivateKey {
                        pem: Zeroizing::new(secret.expose().to_string()),
                        passphrase: None,
                    },
                    ctx,
                ));
            }
            AuthMethod::SshAgent | AuthMethod::KeyboardInteractive => {}
        }
    }

    // Fallback: try explicit identity_file or standard OpenSSH private key path on disk
    if let Some(pem) = try_read_identity_pem(host.identity_file.as_deref()) {
        return Ok((
            SshAuthSecret::PrivateKey {
                pem,
                passphrase: None,
            },
            ctx,
        ));
    }

    Err(format!(
        "连接「{}」缺少可用凭据：请在「安全与系统 -> Vault」存入 Scope=SSH 的密码/私钥，或确保 ~/.ssh/id_ed25519 可读",
        host.name
    ))
}

fn extract_placeholder_ids(template: &str, prefix: &str) -> Vec<String> {
    let needle = format!("{{{{{prefix}");
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        if let Some(end) = after.find("}}") {
            let id = after[..end].trim();
            if !id.is_empty() {
                out.push(id.to_string());
            }
            rest = &after[end + 2..];
        } else {
            break;
        }
    }
    out
}

fn try_read_identity_pem(configured: Option<&str>) -> Option<Zeroizing<String>> {
    let mut candidates = Vec::new();
    if let Some(raw) = configured {
        candidates.push(expand_tilde(raw));
    }
    if let Some(home) = user_home_dir() {
        candidates.push(home.join(".ssh").join("id_ed25519"));
        candidates.push(home.join(".ssh").join("id_rsa"));
    }
    for path in candidates {
        if path.is_file()
            && let Ok(text) = std::fs::read_to_string(&path)
            && text.contains("PRIVATE KEY")
        {
            return Some(Zeroizing::new(text));
        }
    }
    None
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(stripped) = raw.strip_prefix("~/")
        && let Some(home) = user_home_dir()
    {
        return home.join(stripped);
    }
    PathBuf::from(raw)
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn load_known_host_fp(path: &Path, host_port: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let kh: KnownHostsFile = serde_json::from_str(&text).ok()?;
    kh.fingerprints.get(host_port).cloned()
}

fn save_known_host_fp(path: &Path, host_port: &str, fp: &str) {
    let mut kh: KnownHostsFile = std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    kh.fingerprints
        .insert(host_port.to_string(), fp.to_string());
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&kh) {
        let _ = std::fs::write(path, json);
    }
}

pub fn merge_ssh_config_into_store(store: &mut SshAssetStore, ssh_config_text: &str) -> usize {
    let parsed = parse_ssh_config(ssh_config_text);
    let mut added = 0;
    for host in parsed {
        let exists = store.hosts.iter().any(|h| {
            h.id == host.id
                || (h.name == host.name && h.hostname == host.hostname && h.port == host.port)
        });
        if !exists {
            store.hosts.push(host);
            added += 1;
        }
    }
    added
}

fn read_local_dir(dir: &Path) -> Vec<LocalFsEntry> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
        let size_bytes = meta.map(|m| m.len()).unwrap_or(0);
        out.push(LocalFsEntry {
            name,
            path,
            is_dir,
            size_bytes,
        });
    }
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    out
}

fn highlight_rgba(color: HighlightColor) -> Rgba {
    match color {
        HighlightColor::Red => rgb(0xF87171),
        HighlightColor::Amber => rgb(0xFBBF24),
        HighlightColor::Green => rgb(0x4ADE80),
        HighlightColor::Cyan => rgb(0x22D3EE),
        HighlightColor::Purple => rgb(0xC084FC),
        HighlightColor::Blue => rgb(0x60A5FA),
    }
}

fn host_env_color(env: &str) -> Rgba {
    if env.eq_ignore_ascii_case("prod") || env.eq_ignore_ascii_case("production") {
        rgb(0xDC2626)
    } else if env.eq_ignore_ascii_case("staging") || env.eq_ignore_ascii_case("uat") {
        rgb(0xD97706)
    } else if env.eq_ignore_ascii_case("local") {
        rgb(0x0F766E)
    } else {
        rgb(0x2563EB)
    }
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSegment {
    pub text: String,
    pub color: Option<HighlightColor>,
    pub bold: bool,
}

/// Split a terminal line into non-overlapping styled segments using `apply_highlight_set`.
pub fn build_highlighted_segments(line: &str, set: Option<&HighlightSet>) -> Vec<RenderedSegment> {
    let Some(hset) = set else {
        return vec![RenderedSegment {
            text: line.to_string(),
            color: None,
            bold: false,
        }];
    };
    let spans = apply_highlight_set(hset, line);
    if spans.is_empty() {
        return vec![RenderedSegment {
            text: line.to_string(),
            color: None,
            bold: false,
        }];
    }
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for span in spans {
        if span.start < cursor
            || span.end > line.len()
            || !line.is_char_boundary(span.start)
            || !line.is_char_boundary(span.end)
        {
            continue;
        }
        if span.start > cursor {
            out.push(RenderedSegment {
                text: line[cursor..span.start].to_string(),
                color: None,
                bold: false,
            });
        }
        out.push(RenderedSegment {
            text: line[span.start..span.end].to_string(),
            color: Some(span.color),
            bold: span.bold,
        });
        cursor = span.end;
    }
    if cursor < line.len() {
        out.push(RenderedSegment {
            text: line[cursor..].to_string(),
            color: None,
            bold: false,
        });
    }
    out
}

pub fn render_ssh(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> AnyElement {
    let theme = cx.theme();
    let border = theme.border;
    let secondary = theme.secondary;

    h_flex()
        .size_full()
        .overflow_hidden()
        .child(render_asset_sidebar(app, border, secondary, cx))
        .child(render_terminal_workspace(app, cx))
        .when(app.ssh.sftp_mode != SftpViewMode::Hidden, |el| {
            el.child(render_sftp_panel(app, cx))
        })
        .into_any_element()
}

fn render_asset_sidebar(
    app: &AtelierApp,
    border: Hsla,
    secondary: Hsla,
    cx: &mut Context<AtelierApp>,
) -> impl IntoElement {
    let muted = cx.theme().muted_foreground;
    let ssh = &app.ssh;
    let filter = ssh.asset_filter_input.read(cx).value().to_lowercase();

    // Group hosts by group name
    let mut grouped: BTreeMap<String, Vec<&HostAsset>> = BTreeMap::new();
    for h in &ssh.store.hosts {
        let matched = filter.is_empty()
            || h.name.to_lowercase().contains(&filter)
            || h.hostname.to_lowercase().contains(&filter)
            || h.group.to_lowercase().contains(&filter)
            || h.tags.iter().any(|t| t.to_lowercase().contains(&filter));
        if matched {
            grouped.entry(h.group.clone()).or_default().push(h);
        }
    }

    let mut host_list = v_flex()
        .id("ssh-asset-list")
        .flex_1()
        .gap_2()
        .overflow_y_scroll();

    // 4A Gateways section
    if !ssh.store.gateways.is_empty() {
        let mut gw_box = v_flex().gap_1();
        gw_box = gw_box.child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(muted)
                .child(format!("4A / 跳板机网关 ({})", ssh.store.gateways.len())),
        );
        for gw in &ssh.store.gateways {
            gw_box = gw_box.child(
                v_flex()
                    .p_2()
                    .gap_1()
                    .rounded_sm()
                    .border_1()
                    .border_color(border)
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .truncate()
                                    .child(gw.name.clone()),
                            )
                            .child(pill(
                                if gw.kind == GatewayKind::Bastion4a {
                                    "4A UGate"
                                } else {
                                    "Jump"
                                },
                                rgb(0x7C3AED),
                            )),
                    )
                    .child(div().text_xs().text_color(muted).truncate().child(format!(
                        "{}:{} · Expect {} 步",
                        gw.hostname,
                        gw.port,
                        gw.expect_steps.len()
                    )))
                    .child(
                        h_flex()
                            .gap_1()
                            .when(gw.legacy_algorithms, |el| {
                                el.child(pill("Legacy算法", rgb(0x475569)))
                            })
                            .when(gw.disable_monitor_probe, |el| {
                                el.child(pill("防审计静默", rgb(0xB45309)))
                            }),
                    ),
            );
        }
        host_list = host_list.child(gw_box);
    }

    // Grouped Hosts
    for (group_name, hosts) in grouped {
        let mut grp = v_flex().gap_1().child(
            div()
                .pt_1()
                .text_xs()
                .font_semibold()
                .text_color(muted)
                .child(format!("{group_name} ({})", hosts.len())),
        );
        for h in hosts {
            let hid = h.id.clone();
            let hid_conn = h.id.clone();
            let selected = ssh.selected_host_id.as_deref() == Some(h.id.as_str());
            let is_prod =
                h.env.eq_ignore_ascii_case("prod") || h.env.eq_ignore_ascii_case("production");
            let has_gw = h.gateway_id.is_some();

            grp = grp.child(
                v_flex()
                    .id(SharedString::from(format!("ssh-host-{}", h.id)))
                    .p_2()
                    .gap_1()
                    .rounded_md()
                    .border_1()
                    .border_color(if is_prod {
                        rgb(0xDC2626).into()
                    } else if selected {
                        rgb(0x2563EB).into()
                    } else {
                        border
                    })
                    .when(is_prod, |el| el.border_l(px(4.0)))
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_semibold()
                                    .truncate()
                                    .child(h.name.clone()),
                            )
                            .child(pill(h.env.to_uppercase(), host_env_color(&h.env))),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .truncate()
                            .child(format!("{}@{}:{}", h.username, h.hostname, h.port)),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .gap_1()
                            .child(
                                h_flex()
                                    .gap_1()
                                    .when(has_gw, |el| el.child(pill("4A穿透", rgb(0x7C3AED))))
                                    .when(h.auto_log, |el| el.child(pill("日志", rgb(0x334155)))),
                            )
                            .child(
                                h_flex()
                                    .gap_1()
                                    .child(
                                        Button::new(SharedString::from(format!("sel-{}", h.id)))
                                            .xsmall()
                                            .ghost()
                                            .label("选中")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.ssh.selected_host_id = Some(hid.clone());
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new(SharedString::from(format!("conn-{}", h.id)))
                                            .xsmall()
                                            .primary()
                                            .label("连接")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let vault = this.vault.clone();
                                                let wake = this.wake_notify.clone();
                                                this.ssh.connect_host_by_id(&hid_conn, vault, wake);
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    ),
            );
        }
        host_list = host_list.child(grp);
    }

    // Optional inline Add Host form
    let add_form = if ssh.add_host_open {
        let mut env_row = h_flex().gap_1();
        for env in ["dev", "staging", "prod"] {
            let env_s = env.to_string();
            let active = ssh.new_host_env == env;
            let mut b = Button::new(SharedString::from(format!("new-env-{env}")))
                .xsmall()
                .label(env.to_uppercase())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ssh.new_host_env = env_s.clone();
                    cx.notify();
                }));
            b = if active { b.primary() } else { b.outline() };
            env_row = env_row.child(b);
        }
        let gw_active = ssh.new_host_gateway_id.is_some();
        let first_gw_id = ssh.store.gateways.first().map(|g| g.id.clone());
        Some(
            v_flex()
                .p_2()
                .gap_1()
                .rounded_md()
                .border_1()
                .border_color(border)
                .child(div().text_xs().font_semibold().child("新增 SSH / 4A 主机"))
                .child(Input::new(&ssh.new_host_name_input).xsmall())
                .child(Input::new(&ssh.new_host_group_input).xsmall())
                .child(env_row)
                .child(Input::new(&ssh.new_host_addr_input).xsmall())
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            div()
                                .w(px(72.0))
                                .child(Input::new(&ssh.new_host_port_input).xsmall()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .child(Input::new(&ssh.new_host_user_input).xsmall()),
                        ),
                )
                .child(Input::new(&ssh.new_host_secret_id_input).xsmall())
                .child(
                    h_flex()
                        .gap_1()
                        .items_center()
                        .when_some(first_gw_id, |el, gid| {
                            el.child(
                                Button::new("toggle-new-gw")
                                    .xsmall()
                                    .outline()
                                    .label(if gw_active {
                                        "4A 网关: 开启"
                                    } else {
                                        "直连 SSH"
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if this.ssh.new_host_gateway_id.is_some() {
                                            this.ssh.new_host_gateway_id = None;
                                        } else {
                                            this.ssh.new_host_gateway_id = Some(gid.clone());
                                        }
                                        cx.notify();
                                    })),
                            )
                        })
                        .child(
                            Button::new("save-new-host")
                                .xsmall()
                                .primary()
                                .label("保存")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.ssh.add_host_from_form(window, cx);
                                    cx.notify();
                                })),
                        ),
                ),
        )
    } else {
        None
    };

    v_flex()
        .w(px(268.0))
        .h_full()
        .p_3()
        .gap_2()
        .bg(secondary)
        .border_r_1()
        .border_color(border)
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(div().text_sm().font_semibold().child("主机资产与 4A 网关"))
                .child(pill(format!("{} 台", ssh.store.hosts.len()), rgb(0x2563EB))),
        )
        .child(
            h_flex()
                .gap_1()
                .child(
                    Button::new("spawn-local-pty")
                        .xsmall()
                        .primary()
                        .label("+ 本地终端")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.spawn_local_terminal();
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("toggle-add-host")
                        .xsmall()
                        .outline()
                        .label(if ssh.add_host_open {
                            "收起"
                        } else {
                            "+ 主机"
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.add_host_open = !this.ssh.add_host_open;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("import-ssh-cfg")
                        .xsmall()
                        .ghost()
                        .label("导 ~/.ssh/config")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.import_ssh_config();
                            cx.notify();
                        })),
                ),
        )
        .when_some(add_form, |el, form| el.child(form))
        .child(
            h_flex()
                .gap_1()
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&ssh.portal_uri_input).xsmall()),
                )
                .child(
                    Button::new("launch-portal-uri")
                        .xsmall()
                        .outline()
                        .label("拉起")
                        .on_click(cx.listener(|this, _, window, cx| {
                            let vault = this.vault.clone();
                            let wake = this.wake_notify.clone();
                            this.ssh.handle_portal_uri_launch(vault, wake, window, cx);
                            cx.notify();
                        })),
                ),
        )
        .child(Input::new(&ssh.asset_filter_input).xsmall().cleanable(true))
        .child(host_list)
}

fn render_terminal_workspace(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> impl IntoElement {
    let theme = cx.theme();
    let border = theme.border;
    let muted = theme.muted_foreground;
    let secondary = theme.secondary;
    let ssh = &app.ssh;

    let active_tab = ssh.active_tab();
    let is_active_prod = active_tab.is_some_and(|t| {
        t.env.eq_ignore_ascii_case("prod") || t.env.eq_ignore_ascii_case("production")
    });

    // 1. Top Session Tab Bar + Broadcast + SFTP Mode Controls
    let mut tab_row = h_flex().gap_1().items_center().flex_wrap();
    for tab in &ssh.tabs {
        let tid = tab.id.clone();
        let tid_mute = tab.id.clone();
        let tid_close = tab.id.clone();
        let is_active = ssh.active_tab_id.as_deref() == Some(tab.id.as_str());
        let tab_prod =
            tab.env.eq_ignore_ascii_case("prod") || tab.env.eq_ignore_ascii_case("production");

        let mut select_btn = Button::new(SharedString::from(format!("tab-sel-{}", tab.id)))
            .xsmall()
            .label(format!(
                "{}{}{}",
                if tab.is_alive() { "● " } else { "○ " },
                tab.title,
                if !tab.shell_ready { " [4A菜单]" } else { "" }
            ))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.ssh.active_tab_id = Some(tid.clone());
                cx.notify();
            }));
        select_btn = if is_active {
            select_btn.primary()
        } else {
            select_btn.ghost()
        };

        tab_row = tab_row.child(
            h_flex()
                .items_center()
                .gap(px(2.0))
                .px_1()
                .rounded_sm()
                .border_1()
                .border_color(if tab_prod {
                    rgb(0xDC2626).into()
                } else {
                    border
                })
                .child(select_btn)
                .when(ssh.broadcast.is_enabled(), |el| {
                    el.child(
                        Button::new(SharedString::from(format!("tab-mute-{}", tab.id)))
                            .xsmall()
                            .ghost()
                            .label(if tab.muted { "静默" } else { "播" })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ssh.toggle_tab_muted(&tid_mute);
                                cx.notify();
                            })),
                    )
                })
                .child(
                    Button::new(SharedString::from(format!("tab-close-{}", tab.id)))
                        .xsmall()
                        .ghost()
                        .label("×")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ssh.close_tab(&tid_close);
                            cx.notify();
                        })),
                ),
        );
    }

    let bc_enabled = ssh.broadcast.is_enabled();
    let bc_plan = ssh.broadcast.plan_dispatch();

    let header_bar = h_flex()
        .w_full()
        .px_3()
        .py_2()
        .gap_2()
        .items_center()
        .justify_between()
        .bg(secondary)
        .border_b_1()
        .border_color(if is_active_prod {
            rgb(0xDC2626).into()
        } else {
            border
        })
        .child(div().flex_1().overflow_hidden().child(tab_row))
        .child(
            h_flex()
                .gap_1()
                .items_center()
                .child({
                    let mut b = Button::new("toggle-broadcast")
                        .xsmall()
                        .label(if bc_enabled {
                            format!("同步广播: 开 ({})", ssh.broadcast.active_count())
                        } else {
                            "同步广播: 关".into()
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            let next = !this.ssh.broadcast.is_enabled();
                            this.ssh.broadcast.set_enabled(next);
                            if !next {
                                this.ssh.pending_confirm = None;
                            }
                            cx.notify();
                        }));
                    if bc_enabled {
                        b = b.danger();
                    } else {
                        b = b.outline();
                    }
                    b
                })
                .child({
                    let mut b = Button::new("sftp-sidebar-btn")
                        .xsmall()
                        .label("侧栏 SFTP")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.sftp_mode = if this.ssh.sftp_mode == SftpViewMode::Sidebar {
                                SftpViewMode::Hidden
                            } else {
                                SftpViewMode::Sidebar
                            };
                            if this.ssh.sftp_mode != SftpViewMode::Hidden {
                                let dir = this.ssh.remote_sftp_dir.clone();
                                this.ssh.trigger_sftp_list(dir);
                            }
                            cx.notify();
                        }));
                    if ssh.sftp_mode == SftpViewMode::Sidebar {
                        b = b.primary();
                    } else {
                        b = b.outline();
                    }
                    b
                })
                .child({
                    let mut b = Button::new("sftp-dual-btn")
                        .xsmall()
                        .label("双栏 SFTP")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.sftp_mode = if this.ssh.sftp_mode == SftpViewMode::DualPane {
                                SftpViewMode::Hidden
                            } else {
                                SftpViewMode::DualPane
                            };
                            if this.ssh.sftp_mode != SftpViewMode::Hidden {
                                let dir = this.ssh.remote_sftp_dir.clone();
                                this.ssh.trigger_sftp_list(dir);
                            }
                            cx.notify();
                        }));
                    if ssh.sftp_mode == SftpViewMode::DualPane {
                        b = b.primary();
                    } else {
                        b = b.outline();
                    }
                    b
                }),
        );

    // 2. Broadcast 3-layer Guard Banner (shown whenever broadcast is ON)
    let broadcast_banner = if bc_enabled {
        let danger_bg = if bc_plan.requires_prod_confirm {
            rgb(0x7F1D1D)
        } else {
            rgb(0x78350F)
        };
        let danger_border = if bc_plan.requires_prod_confirm {
            rgb(0xEF4444)
        } else {
            rgb(0xF59E0B)
        };
        Some(
            h_flex()
                .w_full()
                .px_3()
                .py_2()
                .gap_2()
                .items_center()
                .justify_between()
                .bg(danger_bg)
                .border_b_1()
                .border_color(danger_border)
                .child(
                    v_flex()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_xs()
                                .font_bold()
                                .text_color(rgb(0xFEF2F2))
                                .child(if bc_plan.requires_prod_confirm {
                                    format!(
                                        "⚠ 生产环境同步广播警戒 · 已激活 {} 台（含 prod：{}）· 每次广播均强制二次确认",
                                        bc_plan.active_targets.len(),
                                        bc_plan.affected_prod_names.join(", ")
                                    )
                                } else {
                                    format!(
                                        "多终端同步广播已激活：{} 台就绪目标",
                                        bc_plan.active_targets.len()
                                    )
                                }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(0xFDE68A))
                                .child(format!(
                                    "3 层安全护栏：跳过 4A 未就绪 {} 台 [{}] · 已单 Tab 静默 {} 台 [{}]",
                                    bc_plan.skipped_not_ready.len(),
                                    bc_plan.skipped_not_ready.join(", "),
                                    bc_plan.skipped_muted.len(),
                                    bc_plan.skipped_muted.join(", ")
                                )),
                        ),
                )
                .child(
                    Button::new("bc-panic-stop")
                        .danger()
                        .small()
                        .label("■ 总闸急停")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.broadcast.panic_stop();
                            this.ssh.pending_confirm = None;
                            this.ssh.status_msg = "已触发广播总闸急停：所有同步广播立即断开".into();
                            cx.notify();
                        })),
                ),
        )
    } else {
        None
    };

    // 3. Active Terminal Control Strip (Highlight Sets + Ctrl-C/D + Status)
    let active_hl_id = active_tab.and_then(|t| t.highlight_set_id.clone());
    let mut hl_row = h_flex().gap_1().items_center();
    hl_row = hl_row.child(div().text_xs().text_color(muted).child("高亮规则:"));
    for set in &ssh.highlight_sets {
        let sid = set.id.clone();
        let active = active_hl_id.as_deref() == Some(set.id.as_str());
        let mut b = Button::new(SharedString::from(format!("hl-{}", set.id)))
            .xsmall()
            .label(set.id.clone())
            .on_click(cx.listener(move |this, _, _, cx| {
                if let Some(t) = this.ssh.active_tab_mut() {
                    t.highlight_set_id = Some(sid.clone());
                }
                cx.notify();
            }));
        b = if active { b.primary() } else { b.ghost() };
        hl_row = hl_row.child(b);
    }
    hl_row = hl_row.child({
        let mut b = Button::new("hl-off")
            .xsmall()
            .label("关闭")
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(t) = this.ssh.active_tab_mut() {
                    t.highlight_set_id = None;
                }
                cx.notify();
            }));
        b = if active_hl_id.is_none() {
            b.primary()
        } else {
            b.ghost()
        };
        b
    });

    let active_snap = active_tab.map(TerminalTab::snapshot);
    let active_zmodem = active_tab.and_then(|t| {
        let z = active_snap.as_ref().and_then(|s| s.last_zmodem)?;
        if t.dismissed_zmodem == Some(z) {
            None
        } else {
            Some(z)
        }
    });

    let ctrl_strip = h_flex()
        .w_full()
        .px_3()
        .py_1()
        .gap_2()
        .items_center()
        .justify_between()
        .border_b_1()
        .border_color(border)
        .child(hl_row)
        .child(
            h_flex()
                .gap_1()
                .items_center()
                .when_some(active_tab.and_then(|t| t.fingerprint.clone()), |el, fp| {
                    el.child(pill(
                        format!("TOFU {}", &fp[..fp.len().min(18)]),
                        rgb(0x0F766E),
                    ))
                })
                .when_some(
                    active_tab.and_then(|t| {
                        t.log_path
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .map(|f| f.to_string_lossy().to_string())
                    }),
                    |el, fname| el.child(pill(format!("日志 {fname}"), rgb(0x334155))),
                )
                .when_some(active_tab.map(|t| t.status_text.clone()), |el, st| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .truncate()
                            .max_w(px(220.0))
                            .child(st),
                    )
                })
                .child(
                    Button::new("send-ctrl-c")
                        .xsmall()
                        .outline()
                        .label("Ctrl+C")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.send_control_to_active("\x03", "Ctrl+C");
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("send-ctrl-d")
                        .xsmall()
                        .outline()
                        .label("Ctrl+D")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.send_control_to_active("\x04", "Ctrl+D");
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("send-clear")
                        .xsmall()
                        .ghost()
                        .label("清屏")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.send_control_to_active("\x0c", "Ctrl+L");
                            cx.notify();
                        })),
                ),
        );

    // 4. Optional 4A MFA Interactive Prompt Bar
    let mfa_bar = active_tab.and_then(|t| t.mfa_prompt.clone()).map(|label| {
        h_flex()
            .w_full()
            .px_3()
            .py_2()
            .gap_2()
            .items_center()
            .bg(rgb(0x451A03))
            .border_b_1()
            .border_color(rgb(0xF59E0B))
            .child(pill("4A MFA", rgb(0xD97706)))
            .child(div().text_xs().text_color(rgb(0xFEF3C7)).child(label))
            .child(
                div()
                    .w(px(220.0))
                    .child(Input::new(&ssh.mfa_input).xsmall()),
            )
            .child(
                Button::new("submit-mfa-code")
                    .primary()
                    .xsmall()
                    .label("提交验证码 (不落日志)")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.ssh.submit_mfa_code(window, cx);
                        cx.notify();
                    })),
            )
    });

    // 5. Optional Zmodem (`rz`/`sz`) Banner
    let zmodem_bar = active_zmodem.map(|trigger| {
        let desc = match trigger {
            ZmodemTrigger::RemoteSendFile => {
                "检测到远端 Zmodem `sz` (ZRQINIT) 传输头：可穿透 4A 堡垒机接收文件（无需 SFTP 端口）"
            }
            ZmodemTrigger::RemoteReceiveFile => {
                "检测到远端 Zmodem `rz` (ZRINIT) 传输头：远端正在等待本地上传文件"
            }
        };
        h_flex()
            .w_full()
            .px_3()
            .py_1()
            .gap_2()
            .items_center()
            .justify_between()
            .bg(rgb(0x1E3A8A))
            .border_b_1()
            .border_color(rgb(0x3B82F6))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(pill("ZMODEM", rgb(0x2563EB)))
                    .child(div().text_xs().text_color(rgb(0xEFF6FF)).child(desc)),
            )
            .child(
                Button::new("dismiss-zmodem")
                    .xsmall()
                    .ghost()
                    .label("知道了")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(t) = this.ssh.active_tab_mut() {
                            t.dismissed_zmodem = Some(trigger);
                        }
                        cx.notify();
                    })),
            )
    });

    // 6. Main Terminal Grid Canvas (with HighlightSet spans)
    let active_set = active_hl_id
        .as_deref()
        .and_then(|id| ssh.highlight_sets.iter().find(|s| s.id == id));

    let mut term_canvas = v_flex()
        .id("ssh-terminal-canvas")
        .flex_1()
        .w_full()
        .p_3()
        .gap(px(2.0))
        .bg(rgb(0x0B1120))
        .overflow_y_scroll()
        .when(is_active_prod, |el| {
            el.border_2().border_color(rgb(0xDC2626))
        });

    if let Some(snap) = &active_snap {
        for (idx, line) in snap.lines.iter().enumerate() {
            let is_cursor_row = idx == snap.cursor_row;
            if line.is_empty() && !is_cursor_row {
                term_canvas = term_canvas.child(div().h(px(16.0)));
                continue;
            }
            let segments = build_highlighted_segments(line, active_set);
            let mut row = h_flex()
                .w_full()
                .min_h(px(17.0))
                .items_center()
                .font_family("Menlo")
                .text_xs();
            for seg in segments {
                let mut cell = div()
                    .text_color(seg.color.map(highlight_rgba).unwrap_or(rgb(0xE2E8F0)))
                    .child(seg.text);
                if seg.bold {
                    cell = cell.font_bold();
                }
                row = row.child(cell);
            }
            if is_cursor_row {
                row = row.child(div().ml(px(2.0)).w(px(7.0)).h(px(13.0)).bg(rgb(0x38BDF8)));
            }
            term_canvas = term_canvas.child(row);
        }
    } else {
        term_canvas = term_canvas.child(
            v_flex()
                .size_full()
                .items_center()
                .justify_center()
                .gap_2()
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0x94A3B8))
                        .child("暂无活跃终端会话"),
                )
                .child(
                    Button::new("empty-spawn-local")
                        .primary()
                        .small()
                        .label("启动本地真实终端 (Zsh / PowerShell)")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.spawn_local_terminal();
                            cx.notify();
                        })),
                ),
        );
    }

    // 7. Lightweight Server Monitor Bar (with 4A anti-audit silence guard!)
    let monitor_bar = render_monitor_bar(active_tab, active_snap.as_ref(), border, secondary, cx);

    // 8. Quick Command Bar (Single Source of Truth from mod-knowledge `atelier:ssh`!)
    let quick_cmds = app.knowledge.ssh_quick_commands();
    let mut quick_row = h_flex().gap_1().items_center().flex_wrap();
    quick_row = quick_row.child(pill("知识库快捷指令 (仅填入不执行)", rgb(0x1D4ED8)));
    if quick_cmds.is_empty() {
        quick_row = quick_row.child(
            div()
                .text_xs()
                .text_color(muted)
                .child("在「知识聚合」中编写 ```bash atelier:ssh 代码块即可自动同步到此处"),
        );
    } else {
        for (i, snippet) in quick_cmds.iter().take(6).enumerate() {
            let cmd = snippet.render_command(&BTreeMap::new());
            let title = snippet.title.clone();
            quick_row = quick_row.child(
                Button::new(("ssh-quick-cmd", i))
                    .xsmall()
                    .outline()
                    .label(snippet.title.clone())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        // Safety redline: ONLY fill Compose Bar, NEVER auto-send Enter!
                        this.ssh.fill_compose_bar(&cmd, &title, window, cx);
                        cx.notify();
                    })),
            );
        }
    }

    // 9. SafetyGuard / Prod Broadcast Confirmation Banner
    let confirm_banner = ssh.pending_confirm.as_ref().map(|pending| {
        v_flex()
            .w_full()
            .p_3()
            .gap_2()
            .bg(rgb(0x450A0A))
            .border_t_2()
            .border_color(rgb(0xEF4444))
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_xs().font_bold().text_color(rgb(0xFEE2E2)).child(
                        if pending.is_broadcast && pending.is_prod {
                            "🛑 生产环境多终端广播拦截 —— 必须人工二次确认"
                        } else if pending.is_prod {
                            "🛑 生产环境高危命令拦截 —— 必须人工二次确认"
                        } else if pending.is_broadcast {
                            "⚠ 多终端广播高危命令拦截 —— 请核对后确认是否执行"
                        } else {
                            "⚠ 高危命令拦截 —— 请核对后确认是否执行"
                        },
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("confirm-danger-exec")
                                    .danger()
                                    .xsmall()
                                    .label("确认强制执行")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.ssh.confirm_pending_dispatch(window, cx);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("cancel-danger-exec")
                                    .outline()
                                    .xsmall()
                                    .label("取消拦截")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.ssh.cancel_pending_dispatch();
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(div().text_xs().text_color(rgb(0xFCA5A5)).child(format!(
                "目标会话 ({})：{} · 原因：{}",
                pending.target_names.len(),
                pending.target_names.join(", "),
                pending.reasons.join("；")
            )))
            .child(
                div()
                    .p_2()
                    .rounded_sm()
                    .bg(rgb(0x1F2937))
                    .font_family("Menlo")
                    .text_xs()
                    .text_color(rgb(0xF8FAFC))
                    .child(pending.command.clone()),
            )
    });

    // 10. Bottom Xshell Compose Bar
    let compose_bar = v_flex()
        .w_full()
        .p_2()
        .gap_2()
        .bg(secondary)
        .border_t_1()
        .border_color(border)
        .child(quick_row)
        .child(
            h_flex()
                .w_full()
                .gap_2()
                .items_end()
                .child(
                    div()
                        .flex_1()
                        .h(px(64.0))
                        .child(Input::new(&ssh.compose_input).h_full()),
                )
                .child(
                    v_flex()
                        .gap_1()
                        .child(
                            Button::new("compose-send-active")
                                .primary()
                                .small()
                                .label("发送到当前终端")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.ssh.request_dispatch_compose(false, window, cx);
                                    cx.notify();
                                })),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .when(bc_enabled, |el| {
                                    el.child(
                                        Button::new("compose-broadcast")
                                            .danger()
                                            .xsmall()
                                            .label(format!(
                                                "广播 ({})",
                                                ssh.broadcast.active_count()
                                            ))
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.ssh.request_dispatch_compose(true, window, cx);
                                                cx.notify();
                                            })),
                                    )
                                })
                                .child(
                                    Button::new("compose-clear")
                                        .ghost()
                                        .xsmall()
                                        .label("清空")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.ssh.pending_confirm = None;
                                            this.ssh.compose_input.update(cx, |i, cx| {
                                                i.set_value(String::new(), window, cx)
                                            });
                                            cx.notify();
                                        })),
                                ),
                        ),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(muted)
                .truncate()
                .child(ssh.status_msg.clone()),
        );

    v_flex()
        .flex_1()
        .h_full()
        .overflow_hidden()
        .child(header_bar)
        .when_some(broadcast_banner, |el, b| el.child(b))
        .child(ctrl_strip)
        .when_some(mfa_bar, |el, b| el.child(b))
        .when_some(zmodem_bar, |el, b| el.child(b))
        .child(term_canvas)
        .child(monitor_bar)
        .when_some(confirm_banner, |el, b| el.child(b))
        .child(compose_bar)
}

fn render_monitor_bar(
    active_tab: Option<&TerminalTab>,
    snap: Option<&TerminalSnapshot>,
    border: Hsla,
    secondary: Hsla,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let muted = cx.theme().muted_foreground;
    let Some(tab) = active_tab else {
        return h_flex()
            .w_full()
            .px_3()
            .py_1()
            .bg(secondary)
            .border_t_1()
            .border_color(border)
            .child(
                div()
                    .text_xs()
                    .text_color(muted)
                    .child("服务器状态监控条：未连接会话"),
            );
    };

    let cwd_text = snap
        .and_then(|s| s.cwd_osc7.clone())
        .unwrap_or_else(|| "OSC 7 未上报".into());

    let mut bar = h_flex()
        .w_full()
        .px_3()
        .py_1()
        .gap_2()
        .items_center()
        .justify_between()
        .bg(secondary)
        .border_t_1()
        .border_color(border);

    match &tab.monitor_policy {
        Err(reason) => {
            let badge_bg = if tab.is_4a_bastion {
                rgb(0xB45309)
            } else {
                rgb(0x334155)
            };
            bar = bar.child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(pill(
                        if tab.is_4a_bastion {
                            "4A 防审计静默：已禁后台 /proc 探针"
                        } else {
                            "本地 PTY 状态"
                        },
                        badge_bg,
                    ))
                    .child(div().text_xs().text_color(muted).truncate().child(format!(
                        "{reason} · CWD: {cwd_text} · 接收 {}",
                        format_bytes_human(tab.bytes_received() as u64)
                    ))),
            );
        }
        Ok(()) => {
            let m = &tab.metrics;
            bar = bar
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(pill(format!("CPU {:.1}%", m.cpu_pct), rgb(0x2563EB)))
                        .child(pill(
                            format!("MEM {}/{} MB", m.mem_used_mb, m.mem_total_mb),
                            rgb(0x0F766E),
                        ))
                        .child(pill(
                            format!("DISK / {:.0}%", m.disk_root_pct),
                            rgb(0x7C3AED),
                        ))
                        .child(div().text_xs().text_color(muted).child(format!(
                            "NET ↓{} ↑{} · CWD: {cwd_text}",
                            format_bytes_human(m.net_rx_bytes),
                            format_bytes_human(m.net_tx_bytes)
                        ))),
                )
                .child(
                    Button::new("run-proc-probe")
                        .xsmall()
                        .outline()
                        .label("刷新 /proc 探针")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.ssh.trigger_monitor_probe();
                            cx.notify();
                        })),
                );
        }
    }

    bar
}

fn render_sftp_panel(app: &AtelierApp, cx: &mut Context<AtelierApp>) -> impl IntoElement {
    let theme = cx.theme();
    let border = theme.border;
    let muted = theme.muted_foreground;
    let secondary = theme.secondary;
    let ssh = &app.ssh;
    let dual = ssh.sftp_mode == SftpViewMode::DualPane;

    // Remote SFTP entries list
    let mut remote_list = v_flex()
        .id("sftp-remote-list")
        .flex_1()
        .gap_1()
        .overflow_y_scroll();
    if ssh.remote_entries.is_empty() {
        remote_list = remote_list.child(
            div()
                .p_2()
                .text_xs()
                .text_color(muted)
                .child("暂无远端 SFTP 文件列表（连接 SSH 后点击「刷新」）"),
        );
    } else {
        for (i, entry) in ssh.remote_entries.iter().enumerate() {
            let path = entry.path.clone();
            let entry_dl = entry.clone();
            let is_dir = entry.is_dir;
            remote_list = remote_list.child(
                h_flex()
                    .id(("sftp-rem", i))
                    .w_full()
                    .px_2()
                    .py_1()
                    .gap_1()
                    .items_center()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .child(div().flex_1().text_xs().truncate().child(format!(
                        "{} {} ({})",
                        if is_dir { "[DIR]" } else { "[FILE]" },
                        entry.name,
                        format_bytes_human(entry.size_bytes)
                    )))
                    .child(if is_dir {
                        Button::new(("sftp-cd", i))
                            .xsmall()
                            .ghost()
                            .label("进入")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ssh.trigger_sftp_list(path.clone());
                                cx.notify();
                            }))
                    } else {
                        Button::new(("sftp-edit", i))
                            .xsmall()
                            .ghost()
                            .label("编辑")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ssh.trigger_sftp_open_edit(path.clone());
                                cx.notify();
                            }))
                    })
                    .when(!is_dir, |el| {
                        el.child(
                            Button::new(("sftp-dl", i))
                                .xsmall()
                                .ghost()
                                .label("下载")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ssh.trigger_sftp_download(&entry_dl);
                                    cx.notify();
                                })),
                        )
                    }),
            );
        }
    }

    // Optional local pane for Dual-Pane SFTP mode
    let local_pane = if dual {
        let parent_dir = ssh.local_sftp_dir.parent().map(Path::to_path_buf);
        let mut local_list = v_flex()
            .id("sftp-local-list")
            .flex_1()
            .gap_1()
            .overflow_y_scroll();
        for (i, item) in ssh.local_entries.iter().take(80).enumerate() {
            let p = item.path.clone();
            let is_dir = item.is_dir;
            local_list = local_list.child(
                h_flex()
                    .id(("sftp-loc", i))
                    .w_full()
                    .px_2()
                    .py_1()
                    .gap_1()
                    .items_center()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .child(div().flex_1().text_xs().truncate().child(format!(
                        "{} {} ({})",
                        if is_dir { "[DIR]" } else { "[FILE]" },
                        item.name,
                        format_bytes_human(item.size_bytes)
                    )))
                    .when(is_dir, |el| {
                        el.child(
                            Button::new(("sftp-loc-cd", i))
                                .xsmall()
                                .ghost()
                                .label("进入")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ssh.navigate_local_sftp(p.clone());
                                    cx.notify();
                                })),
                        )
                    }),
            );
        }
        Some(
            v_flex()
                .flex_1()
                .h_full()
                .pr_2()
                .gap_1()
                .border_r_1()
                .border_color(border)
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_xs().font_semibold().child("本地目录"))
                        .when_some(parent_dir, |el, parent| {
                            el.child(
                                Button::new("sftp-loc-up")
                                    .xsmall()
                                    .ghost()
                                    .label("上级 ..")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.ssh.navigate_local_sftp(parent.clone());
                                        cx.notify();
                                    })),
                            )
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(muted)
                        .truncate()
                        .child(ssh.local_sftp_dir.display().to_string()),
                )
                .child(local_list),
        )
    } else {
        None
    };

    // Remote inline config editor (< 5 MiB + mtime optimistic lock)
    let edit_panel = ssh.remote_edit_handle.as_ref().map(|handle| {
        v_flex()
            .w_full()
            .p_2()
            .gap_1()
            .rounded_md()
            .border_1()
            .border_color(rgb(0x2563EB))
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .font_semibold()
                            .truncate()
                            .child(format!("在线编辑: {}", handle.remote_path)),
                    )
                    .child(pill(
                        format!("mtime {}", handle.original_mtime_unix),
                        rgb(0x0F766E),
                    )),
            )
            .child(
                div()
                    .h(px(140.0))
                    .child(Input::new(&ssh.remote_edit_input).h_full()),
            )
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        Button::new("sftp-save-edit")
                            .primary()
                            .xsmall()
                            .label("安全回写 (校验 mtime)")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ssh.trigger_sftp_save_edit(cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("sftp-close-edit")
                            .ghost()
                            .xsmall()
                            .label("关闭")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ssh.remote_edit_handle = None;
                                cx.notify();
                            })),
                    ),
            )
    });

    // Transfer queue summary
    let mut queue_box = v_flex().gap_1();
    if !ssh.transfer_queue.tasks.is_empty() {
        queue_box = queue_box.child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(muted)
                .child(format!("传输队列 ({})", ssh.transfer_queue.tasks.len())),
        );
        for task in ssh.transfer_queue.tasks.iter().rev().take(4) {
            queue_box =
                queue_box.child(div().text_xs().text_color(muted).truncate().child(format!(
                    "{:?} {} · {:?} ({} B)",
                    task.direction, task.remote_path, task.state, task.transferred_bytes
                )));
        }
    }

    v_flex()
        .w(px(if dual { 520.0 } else { 290.0 }))
        .h_full()
        .p_3()
        .gap_2()
        .bg(secondary)
        .border_l_1()
        .border_color(border)
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(div().text_sm().font_semibold().child(if dual {
                    "双栏 SFTP 文件传输"
                } else {
                    "侧栏 SFTP (OSC 7)"
                }))
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            Button::new("toggle-osc7-follow")
                                .xsmall()
                                .outline()
                                .label(if ssh.sftp_follow_osc7 {
                                    "OSC7跟随: 开"
                                } else {
                                    "OSC7跟随: 关"
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ssh.sftp_follow_osc7 = !this.ssh.sftp_follow_osc7;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("close-sftp-panel")
                                .xsmall()
                                .ghost()
                                .label("×")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.ssh.sftp_mode = SftpViewMode::Hidden;
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(
            h_flex()
                .gap_1()
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&ssh.remote_sftp_path_input).xsmall()),
                )
                .child(
                    Button::new("sftp-refresh-btn")
                        .xsmall()
                        .primary()
                        .label(if ssh.sftp_busy { "..." } else { "刷新" })
                        .on_click(cx.listener(|this, _, _, cx| {
                            let dir = this
                                .ssh
                                .remote_sftp_path_input
                                .read(cx)
                                .value()
                                .trim()
                                .to_string();
                            let target = if dir.is_empty() { "/".into() } else { dir };
                            this.ssh.trigger_sftp_list(target);
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(muted)
                .truncate()
                .child(ssh.sftp_status.clone()),
        )
        .child(
            h_flex()
                .flex_1()
                .w_full()
                .gap_2()
                .overflow_hidden()
                .when_some(local_pane, |el, lp| el.child(lp))
                .child(
                    v_flex()
                        .flex_1()
                        .h_full()
                        .gap_1()
                        .child(div().text_xs().font_semibold().child("远端 SFTP 目录"))
                        .child(remote_list),
                ),
        )
        .when_some(edit_panel, |el, ep| el.child(ep))
        .child(queue_box)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[::core::prelude::v1::test]
    fn ssh_config_import_deduplicates_hosts() {
        let mut store = SshAssetStore::starter_assets();
        let before = store.hosts.len();
        let cfg = r#"
Host *
    ServerAliveInterval 60

Host app-staging-01
    HostName 10.1.2.3
    User ops
    Port 2222
"#;
        assert_eq!(merge_ssh_config_into_store(&mut store, cfg), 1);
        assert_eq!(store.hosts.len(), before + 1);
        // Importing the same config again adds 0 duplicates
        assert_eq!(merge_ssh_config_into_store(&mut store, cfg), 0);
        assert_eq!(store.hosts.len(), before + 1);
    }

    #[::core::prelude::v1::test]
    fn highlight_segments_cover_full_line_without_panicking_on_utf8() {
        let sets = builtin_highlight_sets();
        let line = "2026-12-06 ERROR 502 中文日志 upstream timed out 10.20.30.41";
        let segs = build_highlighted_segments(line, Some(&sets[0]));
        let rebuilt: String = segs.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(rebuilt, line);
        assert!(segs.iter().any(|s| s.color == Some(HighlightColor::Red)));
        assert!(segs.iter().any(|s| s.color == Some(HighlightColor::Cyan)));
    }

    #[::core::prelude::v1::test]
    fn safety_guard_and_broadcast_enforce_three_layer_redlines() {
        let guard = SafetyGuard::default();
        // Knowledge Hub dispatch policy: default auto_run=false NEVER auto-executes
        assert!(!guard.should_auto_execute_dispatch("uptime", "prod", false));
        assert!(matches!(
            guard.check_command("rm -rf /var/data/*", "prod"),
            SafetyCheckResult::NeedsConfirmation { is_prod: true, .. }
        ));

        let mut bc = BroadcastCoordinator::default();
        bc.set_enabled(true);
        bc.register_session(BroadcastTargetMeta {
            session_id: "t1".into(),
            display_name: "prod-web-01".into(),
            env: "prod".into(),
            shell_ready: true,
            muted: false,
        });
        bc.register_session(BroadcastTargetMeta {
            session_id: "t2".into(),
            display_name: "prod-web-02".into(),
            env: "prod".into(),
            shell_ready: false, // 4A menu -> skipped
            muted: false,
        });
        bc.register_session(BroadcastTargetMeta {
            session_id: "t3".into(),
            display_name: "dev-01".into(),
            env: "dev".into(),
            shell_ready: true,
            muted: true,
        });
        let plan = bc.plan_dispatch();
        assert_eq!(plan.active_targets.len(), 1);
        assert_eq!(plan.skipped_not_ready, vec!["prod-web-02"]);
        assert_eq!(plan.skipped_muted, vec!["dev-01"]);
        assert!(plan.requires_prod_confirm);

        bc.panic_stop();
        assert!(!bc.is_enabled());
        assert_eq!(bc.active_count(), 0);
    }

    #[::core::prelude::v1::test]
    fn bastion_4a_silences_monitor_probe_and_real_local_pty_works() {
        let store = SshAssetStore::starter_assets();
        let gw = store.find_gateway("gw_ugate_prod").unwrap();
        let mut h = store.hosts[0].clone();
        h.enable_monitor = true;
        assert!(should_enable_monitor_probe(&h, Some(gw)).is_err());

        let (prog, args): (&str, &[&str]) = if cfg!(windows) {
            ("cmd.exe", &[])
        } else {
            ("/bin/sh", &[])
        };
        let sess = LocalTerminalSession::spawn_command(prog, args, "TrackC PTY", 80, 14).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        sess.write_input("echo TRACK_C_SSH_OK\r\n").unwrap();
        let mut seen = false;
        for _ in 0..45 {
            std::thread::sleep(Duration::from_millis(60));
            if sess
                .snapshot()
                .lines
                .iter()
                .any(|l| l.contains("TRACK_C_SSH_OK"))
            {
                seen = true;
                break;
            }
        }
        assert!(seen, "expected real PTY output in Track C SSH test");
    }
}
