//! Phase 3 (Track J): Multi-User Zero-Knowledge Server Retention, Team Scope, Device & Trash UI.
//!
//! Strictly adheres to Atelier Design System v3:
//! - Palette-only colors (`AtelierPalette`), zero hardcoded hex colors
//! - Kubai linear icons with explicit `.text_color(...)`
//! - Zero plaintext secrets in config (session credentials stored solely in `atelier-vault`
//!   under `SecretScope::Sync`).

use crate::app::AtelierApp;
use crate::icons::{Icon, icon_14};
use crate::theme::{AtelierPalette, dim, mono_font_family};
use crate::ui::{
    BtnKind, kv_row, kv_row_top, seg_container, seg_item, settings_card, toggle_switch, v3_btn,
    v3_btn_state, v3_input,
};
use crate::views::settings_sync::{fetch_sync_secret_from_vault, store_sync_secret_in_vault};
use atelier_host_core::{HostConfig, TaskStatus};
use atelier_sync::{RemoteSyncClient, RemoteSyncReport, RemoteSyncSession, SyncError};
use atelier_sync_proto::{
    DeviceInfo, OrgInfo, RetentionPolicyDto, ScopeInfo, ScopeKind, ScopeRole, ShareSummaryDto,
    TrashItemDto,
};
use atelier_vault::VaultManager;
use chrono::Local;
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{h_flex, v_flex};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerSubTab {
    Overview,
    Team,
    Retention,
    Devices,
    Shares,
}

#[derive(Debug, Clone)]
pub struct ServerDashboardData {
    pub orgs: Vec<OrgInfo>,
    pub scopes: Vec<ScopeInfo>,
    pub devices: Vec<DeviceInfo>,
    pub trash: Vec<TrashItemDto>,
    pub policy: Option<RetentionPolicyDto>,
    pub shares: Vec<ShareSummaryDto>,
}

pub enum ServerSyncEvent {
    Bound {
        task_id: String,
        server_url: String,
        email: String,
        share_base_url: String,
        is_register: bool,
        result: Result<(RemoteSyncSession, Option<String>), String>,
    },
    Synced {
        task_id: String,
        silent: bool,
        result: Result<(RemoteSyncSession, RemoteSyncReport), ServerSyncFailure>,
    },
    DashboardLoaded {
        result: Result<ServerDashboardData, String>,
    },
    ActionDone {
        task_id: String,
        label: String,
        updated_session: Option<RemoteSyncSession>,
        refresh_dashboard: bool,
        result: Result<String, String>,
    },
}

pub enum ServerSyncFailure {
    BulkDeleteBlocked {
        challenge: String,
        delete_count: usize,
        active_count: usize,
    },
    DeviceRevoked,
    Message(String),
}

pub struct ServerSyncPanelState {
    pub subtab: ServerSubTab,
    pub server_url_input: Entity<InputState>,
    pub server_email_input: Entity<InputState>,
    pub server_display_name_input: Entity<InputState>,
    pub server_pass_input: Entity<InputState>,
    pub share_base_url_input: Entity<InputState>,
    pub org_name_input: Entity<InputState>,
    pub team_scope_name_input: Entity<InputState>,
    pub invite_email_input: Entity<InputState>,
    pub soft_delete_days_input: Entity<InputState>,
    pub audit_retain_days_input: Entity<InputState>,

    pub recovery_key_once: Option<String>,
    pub pending_bulk_delete: Option<(String, usize, usize)>,
    pub confirm_unbind: bool,
    pub confirm_revoke_device_id: Option<Uuid>,
    pub confirm_revoke_share_id: Option<String>,
    pub orgs: Vec<OrgInfo>,
    pub scopes: Vec<ScopeInfo>,
    pub devices: Vec<DeviceInfo>,
    pub trash: Vec<TrashItemDto>,
    pub policy: Option<RetentionPolicyDto>,
    pub shares: Vec<ShareSummaryDto>,
    pub last_report_summary: String,
    pub events: Arc<Mutex<Vec<ServerSyncEvent>>>,
    _subscriptions: Vec<Subscription>,
}

impl ServerSyncPanelState {
    pub fn new(config: &HostConfig, window: &mut Window, cx: &mut Context<AtelierApp>) -> Self {
        let server_url_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("https://sync.example.com");
            if !config.sync.server_url.is_empty() {
                s = s.default_value(config.sync.server_url.clone());
            }
            s
        });
        let server_email_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("账号邮箱（如 ops@company.com）");
            if !config.sync.server_email.is_empty() {
                s = s.default_value(config.sync.server_email.clone());
            }
            s
        });
        let server_display_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("显示名称（注册时可选）"));
        let server_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("端到端主口令（用于派生本地加密密钥）")
        });
        let share_base_url_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("分享域名（留空默认服务端地址）");
            if !config.sync.share_base_url.is_empty() {
                s = s.default_value(config.sync.share_base_url.clone());
            }
            s
        });
        let org_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("团队 / 组织名称"));
        let team_scope_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("协作空间名称（如：生产运维组）"));
        let invite_email_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("输入同事账号邮箱邀请加入当前空间"));
        let soft_delete_days_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("30")
                .placeholder("回收站保留天数（7–3650）")
        });
        let audit_retain_days_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("180")
                .placeholder("审计保留天数（30–3650）")
        });

        let sub_url = cx.subscribe(&server_url_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_bind_account(false, cx);
            }
        });
        let sub_email = cx.subscribe(&server_email_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_bind_account(false, cx);
            }
        });
        let sub_name = cx.subscribe(&server_display_name_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_bind_account(true, cx);
            }
        });
        let sub_pass = cx.subscribe(&server_pass_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_bind_account(false, cx);
            }
        });
        let sub_share_base = cx.subscribe(&share_base_url_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_bind_account(false, cx);
            }
        });
        let sub_org = cx.subscribe(&org_name_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_create_team_space(cx);
            }
        });
        let sub_team = cx.subscribe(&team_scope_name_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_create_team_space(cx);
            }
        });
        let sub_invite = cx.subscribe(&invite_email_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_invite_member(cx);
            }
        });
        let sub_soft_del = cx.subscribe(&soft_delete_days_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_save_retention_policy_action(cx);
            }
        });
        let sub_audit_ret = cx.subscribe(&audit_retain_days_input, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.server_save_retention_policy_action(cx);
            }
        });

        Self {
            subtab: ServerSubTab::Overview,
            server_url_input,
            server_email_input,
            server_display_name_input,
            server_pass_input,
            share_base_url_input,
            org_name_input,
            team_scope_name_input,
            invite_email_input,
            soft_delete_days_input,
            audit_retain_days_input,
            recovery_key_once: None,
            pending_bulk_delete: None,
            confirm_unbind: false,
            confirm_revoke_device_id: None,
            confirm_revoke_share_id: None,
            orgs: Vec::new(),
            scopes: Vec::new(),
            devices: Vec::new(),
            trash: Vec::new(),
            policy: None,
            shares: Vec::new(),
            last_report_summary: String::new(),
            events: Arc::new(Mutex::new(Vec::new())),
            _subscriptions: vec![
                sub_url,
                sub_email,
                sub_name,
                sub_pass,
                sub_share_base,
                sub_org,
                sub_team,
                sub_invite,
                sub_soft_del,
                sub_audit_ret,
            ],
        }
    }
}

/// Loads the encrypted `RemoteSyncSession` from Vault (`SecretScope::Sync`).
pub fn load_server_session_from_vault(
    vault: &Arc<Mutex<VaultManager>>,
    config: &HostConfig,
) -> Result<RemoteSyncSession, String> {
    let sec_id = config
        .sync
        .server_session_secret_id
        .as_deref()
        .ok_or_else(|| "尚未绑定服务端账号，请先登录或注册".to_string())?;
    let raw = fetch_sync_secret_from_vault(vault, sec_id)?;
    RemoteSyncSession::from_vault_json(&raw).map_err(|e| format!("读取服务端会话失败：{e}"))
}

/// Persists `RemoteSyncSession` into Vault (`SecretScope::Sync`) with zero plaintext on disk.
pub fn save_server_session_to_vault(
    vault: &Arc<Mutex<VaultManager>>,
    existing_id: Option<String>,
    session: &RemoteSyncSession,
) -> Result<String, String> {
    let json = session
        .to_vault_json()
        .map_err(|e| format!("序列化会话失败：{e}"))?;
    store_sync_secret_in_vault(vault, existing_id, "Atelier 服务端同步会话", json)
}

impl AtelierApp {
    pub fn drain_server_sync_events(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let events: Vec<ServerSyncEvent> = self
            .sync
            .server
            .events
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        if events.is_empty() {
            return false;
        }
        let mut need_refresh = false;
        for ev in events {
            self.sync.busy = false;
            match ev {
                ServerSyncEvent::Bound {
                    task_id,
                    server_url,
                    email,
                    share_base_url,
                    is_register,
                    result,
                } => match result {
                    Ok((session, rec_key)) => {
                        // Align local Vault encryption onto unified UserRootKey so secrets sync across devices
                        if let Ok(mut v) = self.vault.lock() {
                            if v.is_locked() {
                                let _ = v.try_auto_unlock_with_os_keyring();
                            }
                            if !v.is_locked() {
                                let keyring_on = v.is_os_keyring_enabled();
                                let _ = v.rekey_with_raw_key(
                                    session.identity.root_key().as_bytes(),
                                    keyring_on,
                                );
                            } else {
                                let _ = v.unlock_or_init_with_raw_key(
                                    session.identity.root_key().as_bytes(),
                                );
                            }
                        }
                        match save_server_session_to_vault(
                            &self.vault,
                            self.config.sync.server_session_secret_id.clone(),
                            &session,
                        ) {
                            Ok(sec_id) => {
                                self.config.sync.backend = "atelier_server".into();
                                self.config.sync.server_url = server_url;
                                self.config.sync.server_email = email;
                                self.config.sync.share_base_url = share_base_url;
                                self.config.sync.server_user_id = Some(session.user_id.to_string());
                                self.config.sync.server_device_id =
                                    Some(session.device_id.to_string());
                                self.config.sync.active_scope_id =
                                    Some(session.personal_scope_id.to_string());
                                self.config.sync.server_session_secret_id = Some(sec_id);
                                self.save_config();
                                self.sync_vault_state();
                                self.sync
                                    .server
                                    .server_pass_input
                                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                                self.sync.server.recovery_key_once = rec_key;
                                let msg = if is_register {
                                    "服务端账号已注册并绑定，请立即抄录并保存恢复密钥"
                                } else {
                                    "已登录并绑定零知识同步服务端"
                                };
                                self.sync.status_msg = msg.into();
                                self.set_status_banner(msg);
                                self.tasks
                                    .update_task(&task_id, TaskStatus::Completed, Some(msg.into()));
                                need_refresh = true;
                            }
                            Err(e) => {
                                self.sync.status_msg = e.clone();
                                self.tasks
                                    .update_task(&task_id, TaskStatus::Failed(e), None);
                            }
                        }
                    }
                    Err(err) => {
                        let msg = format!("连接服务端失败：{err}");
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(err), None);
                    }
                },
                ServerSyncEvent::Synced {
                    task_id,
                    silent,
                    result,
                } => match result {
                    Ok((updated_sess, report)) => {
                        if let Ok(sec_id) = save_server_session_to_vault(
                            &self.vault,
                            self.config.sync.server_session_secret_id.clone(),
                            &updated_sess,
                        ) {
                            self.config.sync.server_session_secret_id = Some(sec_id);
                        }
                        self.config.sync.last_synced_at = Some(report.timestamp);
                        self.config.sync.last_remote_device =
                            Some(format!("{} (seq #{})", self.config.sync.server_email, report.head_seq));
                        self.save_config();
                        self.sync.server.pending_bulk_delete = None;

                        if report.pulled_items > 0 {
                            self.reload_after_sync_or_restore(
                                Some(report.timestamp),
                                self.config.sync.last_remote_device.clone(),
                                false,
                                window,
                                cx,
                            );
                        }
                        let local_ts = report.timestamp.with_timezone(&Local);
                        let summary = format!(
                            "拉取 {} 项 · 推送 {} 项 · 附件块 +{}（去重跳过 {}）· 审计段 +{} · 版本 #{}",
                            report.pulled_items,
                            report.pushed_items,
                            report.blobs_uploaded,
                            report.blobs_dedup_skipped,
                            report.audit_segments_uploaded,
                            report.head_seq
                        );
                        self.sync.server.last_report_summary = summary.clone();
                        self.sync.last_summary =
                            format!("上次同步 {} · 服务端保留", local_ts.format("%m 月 %d 日 %H:%M"));
                        let msg = format!("服务端同步完成：{summary}");
                        self.sync.status_msg = msg.clone();
                        if !silent {
                            self.set_status_banner(msg.clone());
                        }
                        self.tasks
                            .update_task(&task_id, TaskStatus::Completed, Some(msg));
                        need_refresh = true;
                    }
                    Err(ServerSyncFailure::BulkDeleteBlocked {
                        challenge,
                        delete_count,
                        active_count,
                    }) => {
                        self.sync.server.pending_bulk_delete =
                            Some((challenge, delete_count, active_count));
                        let msg = format!(
                            "触发批量防误删保护：本次拟删除 {delete_count}/{active_count} 项，请在下方确认后重试"
                        );
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(msg), None);
                    }
                    Err(ServerSyncFailure::DeviceRevoked) => {
                        self.config.sync.server_session_secret_id = None;
                        self.save_config();
                        let msg = "当前设备已被远程吊销，请重新登录验证".to_string();
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(msg), None);
                    }
                    Err(ServerSyncFailure::Message(err)) => {
                        let msg = format!("服务端同步失败：{err}");
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(err), None);
                    }
                },
                ServerSyncEvent::DashboardLoaded { result } => match result {
                    Ok(data) => {
                        if let Some(ref pol) = data.policy {
                            let sd = pol.soft_delete_days.to_string();
                            let ar = pol.audit_retain_days.to_string();
                            self.sync
                                .server
                                .soft_delete_days_input
                                .update(cx, |i, cx| i.set_value(sd, window, cx));
                            self.sync
                                .server
                                .audit_retain_days_input
                                .update(cx, |i, cx| i.set_value(ar, window, cx));
                        }
                        self.sync.server.orgs = data.orgs;
                        self.sync.server.scopes = data.scopes;
                        self.sync.server.devices = data.devices;
                        self.sync.server.trash = data.trash;
                        self.sync.server.policy = data.policy;
                        self.sync.server.shares = data.shares;
                    }
                    Err(err) => {
                        self.sync.status_msg = format!("加载服务端信息失败：{err}");
                    }
                },
                ServerSyncEvent::ActionDone {
                    task_id,
                    label,
                    updated_session,
                    refresh_dashboard,
                    result,
                } => {
                    if let Some(sess) = updated_session
                        && let Ok(sec_id) = save_server_session_to_vault(
                            &self.vault,
                            self.config.sync.server_session_secret_id.clone(),
                            &sess,
                        )
                    {
                        self.config.sync.server_session_secret_id = Some(sec_id);
                        self.save_config();
                    }
                    match result {
                        Ok(msg) => {
                            self.sync.status_msg = msg.clone();
                            self.set_status_banner(msg.clone());
                            self.tasks
                                .update_task(&task_id, TaskStatus::Completed, Some(msg));
                            if refresh_dashboard {
                                need_refresh = true;
                            }
                        }
                        Err(err) => {
                            let msg = format!("{label}失败：{err}");
                            self.sync.status_msg = msg.clone();
                            self.tasks
                                .update_task(&task_id, TaskStatus::Failed(err), None);
                        }
                    }
                }
            }
        }
        if need_refresh {
            self.server_refresh_dashboard(cx);
        }
        true
    }

    pub fn server_bind_account(&mut self, is_register: bool, cx: &mut Context<Self>) {
        if self.sync.busy {
            return;
        }
        let server_url = self
            .sync
            .server
            .server_url_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let email = self
            .sync
            .server
            .server_email_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let display_name = self
            .sync
            .server
            .server_display_name_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let pass = self
            .sync
            .server
            .server_pass_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let share_base_url = self
            .sync
            .server
            .share_base_url_input
            .read(cx)
            .value()
            .trim()
            .to_owned();

        if server_url.is_empty() || !email.contains('@') || pass.len() < 6 {
            self.sync.status_msg =
                "请填写服务端地址、有效邮箱以及至少 6 位端到端主口令".into();
            cx.notify();
            return;
        }
        let label = if is_register {
            "注册零知识同步账号"
        } else {
            "登录零知识同步服务端"
        };
        let tid = self.tasks.push_task("atelier-sync", label, server_url.clone());
        self.tasks
            .update_task(&tid, TaskStatus::Running { percent: 30 }, None);
        self.sync.busy = true;
        self.sync.status_msg = format!("正在{label}…");

        let net = self.config.network.to_ai_client_config();
        let device_name = self.config.sync.device_id.clone();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("server auth rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                if is_register {
                    let (sess, rec) = client
                        .register(&server_url, &email, &display_name, &pass, &device_name)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok((sess, Some(rec)))
                } else {
                    let sess = client
                        .login(&server_url, &email, &pass, &device_name)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok((sess, None))
                }
            });
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::Bound {
                    task_id: tid,
                    server_url,
                    email,
                    share_base_url,
                    is_register,
                    result: res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_unbind_account(&mut self, cx: &mut Context<Self>) {
        self.config.sync.server_session_secret_id = None;
        self.config.sync.active_scope_id = None;
        self.config.sync.server_user_id = None;
        self.config.sync.server_device_id = None;
        self.save_config();
        self.sync.server.scopes.clear();
        self.sync.server.orgs.clear();
        self.sync.server.devices.clear();
        self.sync.server.trash.clear();
        self.sync.server.shares.clear();
        self.sync.server.policy = None;
        self.sync.server.pending_bulk_delete = None;
        self.sync.server.confirm_unbind = false;
        self.sync.server.confirm_revoke_device_id = None;
        self.sync.server.confirm_revoke_share_id = None;
        self.sync.status_msg = "已解除服务端绑定（本地数据保持完整，分享入口已隐藏）".into();
        cx.notify();
    }

    pub fn server_sync_now(
        &mut self,
        silent: bool,
        confirm_challenge: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.sync.busy {
            return;
        }
        let session = match load_server_session_from_vault(&self.vault, &self.config) {
            Ok(s) => s,
            Err(e) => {
                if !silent {
                    self.sync.status_msg = e;
                    cx.notify();
                }
                return;
            }
        };
        let scope_id = self
            .config
            .sync
            .active_scope_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or(session.personal_scope_id);

        let tid = self
            .tasks
            .push_task("atelier-sync", "服务端增量双向同步", session.server_url.clone());
        self.tasks
            .update_task(&tid, TaskStatus::Running { percent: 25 }, None);
        self.sync.busy = true;
        if !silent {
            self.sync.status_msg = "正在执行零知识端到端双向同步（资产、知识库与审计）…".into();
        }

        let net = self.config.network.to_ai_client_config();
        let data_dir = self.paths.data_dir.clone();
        let cache_dir = self.paths.cache_dir.clone();
        let vault_arc = self.vault.clone();
        let exclude_sec = self.config.sync.server_session_secret_id.clone();
        let spaces = self.knowledge.spaces.clone();
        let sync_audit = self.config.sync.auto_audit_sync;
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("server sync rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net)
                    .map_err(|e| ServerSyncFailure::Message(e.to_string()))?;
                let mut sess = session;
                let mut exclude_refs: Vec<&str> = Vec::new();
                if let Some(ref ex) = exclude_sec {
                    exclude_refs.push(ex.as_str());
                }
                let mut v_guard = vault_arc.lock().ok();
                let sync_res = client
                    .sync_scope_full(
                        &mut sess,
                        scope_id,
                        &data_dir,
                        &cache_dir,
                        v_guard.as_deref_mut(),
                        &exclude_refs,
                        &spaces,
                        sync_audit,
                        confirm_challenge,
                    )
                    .await;
                match sync_res {
                    Ok(report) => Ok((sess, report)),
                    Err(SyncError::BulkDeleteConfirmRequired {
                        challenge,
                        delete_count,
                        active_count,
                    }) => Err(ServerSyncFailure::BulkDeleteBlocked {
                        challenge,
                        delete_count,
                        active_count,
                    }),
                    Err(SyncError::DeviceRevoked) => Err(ServerSyncFailure::DeviceRevoked),
                    Err(other) => Err(ServerSyncFailure::Message(other.to_string())),
                }
            });
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::Synced {
                    task_id: tid,
                    silent,
                    result: res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_refresh_dashboard(&mut self, cx: &mut Context<Self>) {
        let Ok(session) = load_server_session_from_vault(&self.vault, &self.config) else {
            return;
        };
        let scope_id = self
            .config
            .sync
            .active_scope_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or(session.personal_scope_id);
        let net = self.config.network.to_ai_client_config();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("server dash rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                let orgs = client.list_orgs(&session).await.unwrap_or_default();
                let scopes = client.list_scopes(&session).await.map_err(|e| e.to_string())?;
                let devices = client.list_devices(&session).await.unwrap_or_default();
                let trash = client.list_trash(&session, scope_id).await.unwrap_or_default();
                let policy = client.get_retention_policy(&session, scope_id).await.ok();
                let shares = client.list_shares(&session).await.unwrap_or_default();
                Ok(ServerDashboardData {
                    orgs,
                    scopes,
                    devices,
                    trash,
                    policy,
                    shares,
                })
            });
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::DashboardLoaded { result: res });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_create_team_space(&mut self, cx: &mut Context<Self>) {
        let org_name = self
            .sync
            .server
            .org_name_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let scope_name = self
            .sync
            .server
            .team_scope_name_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if scope_name.is_empty() {
            self.sync.status_msg = "请输入要创建的协作空间名称".into();
            cx.notify();
            return;
        }
        let Ok(mut session) = load_server_session_from_vault(&self.vault, &self.config) else {
            self.sync.status_msg = "请先绑定服务端账号".into();
            cx.notify();
            return;
        };
        let existing_org = self.sync.server.orgs.first().map(|o| o.id);
        let tid = self
            .tasks
            .push_task("atelier-sync", "创建团队协作空间", scope_name.clone());
        self.sync.busy = true;
        let net = self.config.network.to_ai_client_config();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("team scope rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                let org_id = match existing_org {
                    Some(id) => id,
                    None => {
                        let name = if org_name.is_empty() {
                            "我的团队".to_string()
                        } else {
                            org_name
                        };
                        client
                            .create_org(&session, &name, true, false)
                            .await
                            .map_err(|e| e.to_string())?
                            .id
                    }
                };
                let sc = client
                    .create_team_scope(&mut session, org_id, &scope_name)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((
                    session,
                    format!("已创建团队协作空间「{scope_name}」（{}）", &sc.id.to_string()[..8]),
                ))
            });
            let (updated_session, msg_res) = match res {
                Ok((s, m)) => (Some(s), Ok(m)),
                Err(e) => (None, Err(e)),
            };
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::ActionDone {
                    task_id: tid,
                    label: "创建团队空间".into(),
                    updated_session,
                    refresh_dashboard: true,
                    result: msg_res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_invite_member(&mut self, cx: &mut Context<Self>) {
        let email = self
            .sync
            .server
            .invite_email_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if !email.contains('@') {
            self.sync.status_msg = "请输入有效的同事账号邮箱".into();
            cx.notify();
            return;
        }
        let Ok(mut session) = load_server_session_from_vault(&self.vault, &self.config) else {
            self.sync.status_msg = "请先绑定服务端账号".into();
            cx.notify();
            return;
        };
        let scope_id = self
            .config
            .sync
            .active_scope_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or(session.personal_scope_id);
        let tid = self
            .tasks
            .push_task("atelier-sync", "邀请成员并分发端到端密钥", email.clone());
        self.sync.busy = true;
        let net = self.config.network.to_ai_client_config();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("invite rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                if session.latest_scope_key(scope_id).is_none() {
                    let _ = client.load_scope_keys(&mut session, scope_id).await;
                }
                client
                    .invite_member_by_email(&mut session, scope_id, &email, ScopeRole::Editor)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((session, format!("已邀请 {email} 加入当前空间并安全分发空间密钥")))
            });
            let (updated_session, msg_res) = match res {
                Ok((s, m)) => (Some(s), Ok(m)),
                Err(e) => (None, Err(e)),
            };
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::ActionDone {
                    task_id: tid,
                    label: "邀请成员".into(),
                    updated_session,
                    refresh_dashboard: true,
                    result: msg_res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_revoke_device_action(&mut self, target_dev: Uuid, cx: &mut Context<Self>) {
        let Ok(session) = load_server_session_from_vault(&self.vault, &self.config) else {
            return;
        };
        let tid = self
            .tasks
            .push_task("atelier-sync", "远程吊销设备", target_dev.to_string());
        self.sync.busy = true;
        let net = self.config.network.to_ai_client_config();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("revoke dev rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                client
                    .revoke_device(&session, target_dev)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok("设备已远程吊销，该设备旧令牌即刻失效".to_string())
            });
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::ActionDone {
                    task_id: tid,
                    label: "吊销设备".into(),
                    updated_session: None,
                    refresh_dashboard: true,
                    result: res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_restore_trash_action(
        &mut self,
        namespace: String,
        item_id: String,
        cx: &mut Context<Self>,
    ) {
        let Ok(session) = load_server_session_from_vault(&self.vault, &self.config) else {
            return;
        };
        let scope_id = self
            .config
            .sync
            .active_scope_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or(session.personal_scope_id);
        let tid = self
            .tasks
            .push_task("atelier-sync", "从回收站恢复条目", format!("{namespace}/{item_id}"));
        self.sync.busy = true;
        let net = self.config.network.to_ai_client_config();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("restore trash rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                let rec = client
                    .restore_item(&session, scope_id, &namespace, &item_id, None)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(format!(
                    "已从回收站恢复 {namespace}/{item_id}（新版本 v{}），点击「立即同步」即可落盘",
                    rec.rev
                ))
            });
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::ActionDone {
                    task_id: tid,
                    label: "恢复条目".into(),
                    updated_session: None,
                    refresh_dashboard: true,
                    result: res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_save_retention_policy_action(&mut self, cx: &mut Context<Self>) {
        let Ok(session) = load_server_session_from_vault(&self.vault, &self.config) else {
            return;
        };
        let scope_id = self
            .config
            .sync
            .active_scope_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or(session.personal_scope_id);
        let soft_days: i32 = self
            .sync
            .server
            .soft_delete_days_input
            .read(cx)
            .value()
            .trim()
            .parse()
            .unwrap_or(30)
            .clamp(7, 3650);
        let audit_days: i32 = self
            .sync
            .server
            .audit_retain_days_input
            .read(cx)
            .value()
            .trim()
            .parse()
            .unwrap_or(180)
            .clamp(30, 3650);
        let mut pol = self.sync.server.policy.clone().unwrap_or(RetentionPolicyDto {
            scope_id,
            soft_delete_days: soft_days,
            full_revision_days: 7,
            daily_revision_days: 30,
            weekly_revision_days: 365,
            audit_retain_days: audit_days,
            bulk_delete_ratio_pct: 30,
            bulk_delete_min_items: 20,
        });
        pol.soft_delete_days = soft_days;
        pol.audit_retain_days = audit_days;

        let tid = self
            .tasks
            .push_task("atelier-sync", "更新数据保留策略", format!("{soft_days}d / {audit_days}d"));
        self.sync.busy = true;
        let net = self.config.network.to_ai_client_config();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("save policy rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                client
                    .update_retention_policy(&session, &pol)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(format!(
                    "数据保留策略已更新：回收站 {soft_days} 天 · 审计留存 {audit_days} 天"
                ))
            });
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::ActionDone {
                    task_id: tid,
                    label: "保存保留策略".into(),
                    updated_session: None,
                    refresh_dashboard: true,
                    result: res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn server_revoke_share_action(&mut self, share_id: String, cx: &mut Context<Self>) {
        let Ok(session) = load_server_session_from_vault(&self.vault, &self.config) else {
            return;
        };
        let tid = self
            .tasks
            .push_task("atelier-sync", "吊销分享链接", share_id.clone());
        self.sync.busy = true;
        let net = self.config.network.to_ai_client_config();
        let ev_q = self.sync.server.events.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("revoke share rt");
            let res = rt.block_on(async {
                let client = RemoteSyncClient::new(&net).map_err(|e| e.to_string())?;
                client
                    .revoke_share(&session, &share_id)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(format!("分享链接 {share_id} 已吊销，外部访问将立即失效"))
            });
            if let Ok(mut g) = ev_q.lock() {
                g.push(ServerSyncEvent::ActionDone {
                    task_id: tid,
                    label: "吊销分享".into(),
                    updated_session: None,
                    refresh_dashboard: true,
                    result: res,
                });
            }
            wake.notify_waiters();
        });
        cx.notify();
    }
}

/// Renders the inline configuration fields inside the main sync card when `AtelierServer` is active.
pub fn render_server_backend_fields(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let bound = app.config.sync.is_server_bound();
    let srv = &app.sync.server;

    v_flex()
        .w_full()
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
                        .child(v3_input(&srv.server_url_input, pal.bg_1, true)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(v3_input(&srv.server_email_input, pal.bg_1, false)),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(v3_input(&srv.server_pass_input, pal.bg_1, false).mask_toggle()),
                )
                .child(
                    div()
                        .w(px(160.0))
                        .flex_none()
                        .child(v3_input(&srv.server_display_name_input, pal.bg_1, false)),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(v3_input(&srv.share_base_url_input, pal.bg_1, true)),
                )
                .child(
                    v3_btn(
                        "srv-login",
                        if bound { "重新登录" } else { "登录绑定" },
                        Some(Icon::Lock),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .when(app.sync.busy, |el| el.opacity(0.55))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.server_bind_account(false, cx);
                    })),
                )
                .child(
                    v3_btn_state(
                        "srv-register",
                        "注册账号",
                        Some(Icon::Plus),
                        BtnKind::Secondary,
                        false,
                        app.sync.busy,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.server_bind_account(true, cx);
                    })),
                )
                .when(bound && !srv.confirm_unbind, |el| {
                    el.child(
                        v3_btn("srv-unbind", "解绑", None, BtnKind::Ghost, false, pal).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.sync.server.confirm_unbind = true;
                                cx.notify();
                            }),
                        ),
                    )
                })
                .when(bound && srv.confirm_unbind, |el| {
                    el.child(
                        v3_btn("srv-unbind-ok", "确认解绑", None, BtnKind::Danger, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.server_unbind_account(cx);
                            })),
                    )
                    .child(
                        v3_btn("srv-unbind-cancel", "取消", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.sync.server.confirm_unbind = false;
                                cx.notify();
                            })),
                    )
                }),
        )
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child(if bound {
                    format!(
                        "已绑定零知识服务端 · {} · 知识库已解锁「安全分享」功能",
                        app.config.sync.server_email
                    )
                } else {
                    "绑定后启用全量端到端数据保留、回收站/历史回滚、团队空间及知识库零知识分享链接".into()
                }),
        )
        .into_any_element()
}

/// Renders the expanded server management cards below the main sync card when bound.
pub fn render_server_management_cards(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Option<AnyElement> {
    let srv = &app.sync.server;
    let bound = app.config.sync.is_server_bound();
    if !bound && srv.recovery_key_once.is_none() && srv.pending_bulk_delete.is_none() {
        return None;
    }

    let mut stack = v_flex().w_full().mt(px(16.0)).gap(px(12.0));

    // One-time Recovery Key banner after registration
    if let Some(ref rec) = srv.recovery_key_once {
        let rec_copy = rec.clone();
        stack = stack.child(
            v_flex()
                .w_full()
                .p(px(14.0))
                .gap(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.accent.opacity(0.10))
                .border_1()
                .border_color(pal.accent.opacity(0.45))
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .items_center()
                        .child(icon_14(Icon::Key, pal.accent_ink))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child("一次性账号恢复密钥（服务端无法重置口令，请务必离线保存）"),
                        ),
                )
                .child(
                    div()
                        .p(px(10.0))
                        .rounded(dim::RAD_BTN)
                        .bg(pal.bg_1)
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.text_1)
                        .child(rec.clone()),
                )
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .justify_end()
                        .child(
                            v3_btn(
                                "srv-copy-rec",
                                "复制恢复密钥",
                                Some(Icon::Copy),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(rec_copy.clone()));
                                this.sync.status_msg = "已复制恢复密钥至剪贴板".into();
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn("srv-ack-rec", "我已安全保存", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.sync.server.recovery_key_once = None;
                                    cx.notify();
                                })),
                        ),
                ),
        );
    }

    // 428 Bulk Delete safety circuit breaker banner
    if let Some((ref challenge, del_cnt, act_cnt)) = srv.pending_bulk_delete {
        let ch = challenge.clone();
        stack = stack.child(
            v_flex()
                .w_full()
                .p(px(14.0))
                .gap(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.danger_tint)
                .border_1()
                .border_color(pal.danger.opacity(0.4))
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .items_center()
                        .child(icon_14(Icon::TriangleAlert, pal.danger))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child(format!(
                                    "批量防误删保护：本次同步拟删除 {del_cnt} / {act_cnt} 项已保留数据"
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .gap(px(8.0))
                        .justify_end()
                        .child(
                            v3_btn(
                                "srv-confirm-bulk-del",
                                "确认执行批量删除",
                                Some(Icon::Trash),
                                BtnKind::Danger,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.server_sync_now(false, Some(ch.clone()), cx);
                            })),
                        )
                        .child(
                            v3_btn("srv-cancel-bulk-del", "取消", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.sync.server.pending_bulk_delete = None;
                                    cx.notify();
                                })),
                        ),
                ),
        );
    }

    if !bound {
        return Some(stack.into_any_element());
    }

    let tabs = seg_container(pal)
        .child(
            seg_item("srv-tab-ov", "空间与同步", srv.subtab == ServerSubTab::Overview, pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.sync.server.subtab = ServerSubTab::Overview;
                    cx.notify();
                })),
        )
        .child(
            seg_item("srv-tab-team", "多人团队", srv.subtab == ServerSubTab::Team, pal).on_click(
                cx.listener(|this, _, _, cx| {
                    this.sync.server.subtab = ServerSubTab::Team;
                    cx.notify();
                }),
            ),
        )
        .child(
            seg_item(
                "srv-tab-ret",
                format!("保留与回收站 ({})", srv.trash.len()),
                srv.subtab == ServerSubTab::Retention,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sync.server.subtab = ServerSubTab::Retention;
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "srv-tab-dev",
                format!("设备 ({})", srv.devices.len()),
                srv.subtab == ServerSubTab::Devices,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sync.server.subtab = ServerSubTab::Devices;
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "srv-tab-shr",
                format!("分享链接 ({})", srv.shares.len()),
                srv.subtab == ServerSubTab::Shares,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sync.server.subtab = ServerSubTab::Shares;
                cx.notify();
            })),
        );

    let sub_body: AnyElement = match srv.subtab {
        ServerSubTab::Overview => {
            let mut card = settings_card(pal)
                .child(
                    kv_row("操作与审计同步", false, pal)
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(12.0))
                                .text_color(pal.text_2)
                                .child("同步时自动增量归档脱敏后的数据库 SQL 审计与终端会话日志"),
                        )
                        .child(toggle_switch(
                            "srv-audit-toggle",
                            app.config.sync.auto_audit_sync,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.config.sync.auto_audit_sync = !this.config.sync.auto_audit_sync;
                            this.save_config();
                            cx.notify();
                        }))),
                )
                .child(
                    kv_row("当前同步空间", false, pal)
                        .child(
                            div()
                                .flex_1()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .text_color(pal.text_2)
                                .child(
                                    app.config
                                        .sync
                                        .active_scope_id
                                        .clone()
                                        .unwrap_or_else(|| "默认个人空间".into()),
                                ),
                        )
                        .child(
                            v3_btn("srv-refresh", "刷新状态", Some(Icon::Sync), BtnKind::Secondary, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.server_refresh_dashboard(cx);
                                })),
                        ),
                );
            if !srv.last_report_summary.is_empty() {
                card = card.child(
                    kv_row("最近同步明细", false, pal).child(
                        div()
                            .flex_1()
                            .text_size(px(12.0))
                            .text_color(pal.text_2)
                            .child(srv.last_report_summary.clone()),
                    ),
                );
            }
            card.into_any_element()
        }
        ServerSubTab::Team => {
            let active_scope = app.config.sync.active_scope_id.as_deref();
            let mut scopes_col = v_flex().w_full().gap(px(6.0));
            for (i, sc) in srv.scopes.iter().enumerate() {
                let sid_str = sc.id.to_string();
                let is_cur = active_scope == Some(sid_str.as_str());
                let kind_lbl = if sc.kind == ScopeKind::Personal {
                    "个人私密空间"
                } else {
                    "团队协作空间"
                };
                let sid_click = sid_str.clone();
                scopes_col = scopes_col.child(
                    h_flex()
                        .w_full()
                        .px(px(10.0))
                        .py(px(8.0))
                        .rounded(dim::RAD_BTN)
                        .bg(if is_cur { pal.raise_2 } else { pal.bg_1 })
                        .border_1()
                        .border_color(if is_cur { pal.accent } else { pal.line })
                        .items_center()
                        .gap(px(8.0))
                        .child(icon_14(Icon::ShieldCheck, if is_cur { pal.accent_ink } else { pal.text_3 }))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.text_1)
                                        .child(format!("{kind_lbl} · {}", &sid_str[..8])),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(pal.text_3)
                                        .child(format!(
                                            "角色：{} · 密钥世代 v{} · 最新序列 #{}",
                                            sc.role.as_str(),
                                            sc.current_epoch,
                                            sc.head_seq
                                        )),
                                ),
                        )
                        .child(
                            v3_btn(
                                ("srv-switch-scope", i),
                                if is_cur { "使用中" } else { "切换" },
                                None,
                                if is_cur { BtnKind::Active } else { BtnKind::Secondary },
                                false,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.config.sync.active_scope_id = Some(sid_click.clone());
                                this.save_config();
                                this.server_refresh_dashboard(cx);
                                cx.notify();
                            })),
                        ),
                );
            }

            settings_card(pal)
                .child(kv_row_top("已有空间", false, pal).child(scopes_col))
                .child(
                    kv_row_top("新建团队空间", false, pal).child(
                        h_flex()
                            .flex_1()
                            .gap(px(8.0))
                            .items_center()
                            .child(div().w(px(150.0)).child(v3_input(&srv.org_name_input, pal.bg_1, false)))
                            .child(div().flex_1().child(v3_input(&srv.team_scope_name_input, pal.bg_1, false)))
                            .child(
                                v3_btn("srv-new-team", "创建空间", Some(Icon::Plus), BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.server_create_team_space(cx);
                                    })),
                            ),
                    ),
                )
                .child(
                    kv_row_top("邀请成员", false, pal).child(
                        h_flex()
                            .flex_1()
                            .gap(px(8.0))
                            .items_center()
                            .child(div().flex_1().child(v3_input(&srv.invite_email_input, pal.bg_1, false)))
                            .child(
                                v3_btn("srv-invite", "安全分发密钥并邀请", Some(Icon::Key), BtnKind::Primary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.server_invite_member(cx);
                                    })),
                            ),
                    ),
                )
                .into_any_element()
        }
        ServerSubTab::Retention => {
            let mut trash_col = v_flex().w_full().gap(px(6.0));
            if srv.trash.is_empty() {
                trash_col = trash_col.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child("回收站为空，删除的数据会在此按保留策略宽限留存"),
                );
            } else {
                for (i, item) in srv.trash.iter().take(20).enumerate() {
                    let ns = item.namespace.clone();
                    let id = item.item_id.clone();
                    trash_col = trash_col.child(
                        h_flex()
                            .w_full()
                            .px(px(10.0))
                            .py(px(6.0))
                            .rounded(dim::RAD_BTN)
                            .bg(pal.bg_1)
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(mono_font_family())
                                    .text_size(px(12.0))
                                    .text_color(pal.text_1)
                                    .truncate()
                                    .child(format!(
                                        "{}/{} (v{} · 删除于 {})",
                                        item.namespace,
                                        item.item_id,
                                        item.rev,
                                        item.deleted_at.with_timezone(&Local).format("%m-%d %H:%M")
                                    )),
                            )
                            .child(
                                v3_btn(("srv-restore-trash", i), "还原", Some(Icon::History), BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.server_restore_trash_action(ns.clone(), id.clone(), cx);
                                    })),
                            ),
                    );
                }
            }

            settings_card(pal)
                .child(
                    kv_row_top("保留期限策略", false, pal).child(
                        h_flex()
                            .flex_1()
                            .gap(px(8.0))
                            .items_center()
                            .child(div().text_size(px(12.0)).text_color(pal.text_3).child("回收站(天)"))
                            .child(div().w(px(76.0)).child(v3_input(&srv.soft_delete_days_input, pal.bg_1, true)))
                            .child(div().text_size(px(12.0)).text_color(pal.text_3).child("审计(天)"))
                            .child(div().w(px(76.0)).child(v3_input(&srv.audit_retain_days_input, pal.bg_1, true)))
                            .child(
                                v3_btn("srv-save-policy", "保存策略", Some(Icon::Check), BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.server_save_retention_policy_action(cx);
                                    })),
                            ),
                    ),
                )
                .child(kv_row_top("服务端回收站", false, pal).child(trash_col))
                .into_any_element()
        }
        ServerSubTab::Devices => {
            let mut dev_col = v_flex().w_full().gap(px(6.0));
            for (i, d) in srv.devices.iter().enumerate() {
                let did = d.id;
                let revoked = d.revoked_at.is_some();
                dev_col = dev_col.child(
                    h_flex()
                        .w_full()
                        .px(px(10.0))
                        .py(px(8.0))
                        .rounded(dim::RAD_BTN)
                        .bg(pal.bg_1)
                        .items_center()
                        .gap(px(8.0))
                        .child(icon_14(Icon::Laptop, if revoked { pal.text_3 } else { pal.text_2 }))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(if revoked { pal.text_3 } else { pal.text_1 })
                                        .child(format!(
                                            "{} ({}){}",
                                            d.device_name,
                                            d.device_os,
                                            if d.is_current { " · 当前设备" } else if revoked { " · 已吊销" } else { "" }
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(pal.text_3)
                                        .child(format!(
                                            "最近活跃 {}",
                                            d.last_seen_at.with_timezone(&Local).format("%m 月 %d 日 %H:%M")
                                        )),
                                ),
                        )
                        .when(!revoked && !d.is_current, |el| {
                            let confirming = srv.confirm_revoke_device_id == Some(did);
                            if confirming {
                                el.child(
                                    v3_btn(
                                        ("srv-revoke-dev-ok", i),
                                        "确认吊销",
                                        Some(Icon::Power),
                                        BtnKind::Danger,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.sync.server.confirm_revoke_device_id = None;
                                        this.server_revoke_device_action(did, cx);
                                    })),
                                )
                                .child(
                                    v3_btn(
                                        ("srv-revoke-dev-no", i),
                                        "取消",
                                        None,
                                        BtnKind::Ghost,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.sync.server.confirm_revoke_device_id = None;
                                        cx.notify();
                                    })),
                                )
                            } else {
                                el.child(
                                    v3_btn(
                                        ("srv-revoke-dev", i),
                                        "远程吊销",
                                        Some(Icon::Power),
                                        BtnKind::Secondary,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.sync.server.confirm_revoke_device_id = Some(did);
                                        cx.notify();
                                    })),
                                )
                            }
                        }),
                );
            }
            settings_card(pal)
                .child(kv_row_top("已登录设备", false, pal).child(dev_col))
                .into_any_element()
        }
        ServerSubTab::Shares => {
            let mut sh_col = v_flex().w_full().gap(px(6.0));
            if srv.shares.is_empty() {
                sh_col = sh_col.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child("尚未创建任何安全分享链接，可在知识库文档右上角点击「分享」生成"),
                );
            } else {
                for (i, sh) in srv.shares.iter().enumerate() {
                    let sid = sh.id.clone();
                    let revoked = sh.revoked_at.is_some();
                    let mode_txt = match sh.mode {
                        atelier_sync_proto::ShareMode::PublicSnapshot => "静态快照",
                        atelier_sync_proto::ShareMode::PublicLive => "跟随更新",
                        atelier_sync_proto::ShareMode::Internal => "团队定向",
                    };
                    sh_col = sh_col.child(
                        h_flex()
                            .w_full()
                            .px(px(10.0))
                            .py(px(8.0))
                            .rounded(dim::RAD_BTN)
                            .bg(pal.bg_1)
                            .items_center()
                            .gap(px(8.0))
                            .child(icon_14(Icon::Link, if revoked { pal.text_3 } else { pal.text_2 }))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .font_family(mono_font_family())
                                            .text_size(px(12.0))
                                            .text_color(if revoked { pal.text_3 } else { pal.text_1 })
                                            .child(format!(
                                                "{} · {mode_txt}{}",
                                                sh.id,
                                                if revoked { "（已吊销）" } else { "" }
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(pal.text_3)
                                            .child(format!(
                                                "浏览 {}{} · {}",
                                                sh.view_count,
                                                sh.max_views.map(|m| format!("/{m}")).unwrap_or_default(),
                                                if sh.has_access_code { "提取码保护" } else { "链接密钥保护" }
                                            )),
                                    ),
                            )
                            .when(!revoked, |el| {
                                let confirming =
                                    srv.confirm_revoke_share_id.as_deref() == Some(sid.as_str());
                                if confirming {
                                    let sid_ok = sid.clone();
                                    el.child(
                                        v3_btn(
                                            ("srv-revoke-sh-ok", i),
                                            "确认吊销",
                                            Some(Icon::X),
                                            BtnKind::Danger,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.sync.server.confirm_revoke_share_id = None;
                                            this.server_revoke_share_action(sid_ok.clone(), cx);
                                        })),
                                    )
                                    .child(
                                        v3_btn(
                                            ("srv-revoke-sh-no", i),
                                            "取消",
                                            None,
                                            BtnKind::Ghost,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.sync.server.confirm_revoke_share_id = None;
                                            cx.notify();
                                        })),
                                    )
                                } else {
                                    let sid_ask = sid.clone();
                                    el.child(
                                        v3_btn(
                                            ("srv-revoke-sh", i),
                                            "吊销",
                                            Some(Icon::X),
                                            BtnKind::Secondary,
                                            false,
                                            pal,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.sync.server.confirm_revoke_share_id =
                                                Some(sid_ask.clone());
                                            cx.notify();
                                        })),
                                    )
                                }
                            }),
                    );
                }
            }
            settings_card(pal)
                .child(kv_row_top("外发分享管理", false, pal).child(sh_col))
                .into_any_element()
        }
    };

    stack = stack
        .child(h_flex().w_full().items_center().justify_between().child(tabs))
        .child(sub_body);

    Some(stack.into_any_element())
}
