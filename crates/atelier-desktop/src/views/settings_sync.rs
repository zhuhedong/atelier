//! Track D: E2E Encrypted Sync & Disaster-Recovery Backup view (`views/settings_sync.rs`).
//!
//! Backed by real `atelier-sync` (Argon2id + zstd + ChaCha20-Poly1305):
//! - Local synced folder backend (iCloud / OneDrive / Syncthing / Dropbox) with conflict backup detection
//! - WebDAV backend (Nextcloud / Jianguoyun / private WebDAV) respecting `NetworkProfile` proxy & CA
//! - One-click full encrypted backup export & restore (with `.bak` local safety copies)
//! - Zero plaintext secrets on disk: passphrases & WebDAV passwords live only in RAM (`Zeroizing`)
//!   or inside `atelier-vault` under `SecretScope::Sync`.

use crate::app::AtelierApp;
use crate::icons::{Icon, icon_14, icon_24};
use crate::theme::{AtelierPalette, dim, format_thousands, mono_font_family};
use crate::ui::{
    self, BtnKind, DropdownItem, browse_icon_btn, kv_row, kv_row_top, seg_container, seg_item,
    settings_card, v3_btn, v3_input,
};
use crate::views::settings::section_head;
use crate::views::settings_sync_server::{
    ServerSyncPanelState, render_server_backend_fields, render_server_management_cards,
};
use atelier_host_core::{AppPaths, HostConfig, TaskStatus};
use atelier_sync::{
    SyncOutcome, SyncSnapshot, export_encrypted_backup, inspect_envelope_meta,
    pull_from_git_repo_dir, pull_from_local_folder, pull_from_webdav, push_to_git_repo_dir,
    push_to_local_folder, push_to_webdav_checked,
};
use atelier_vault::{SecretScope, SecretValue, VaultManager};
use chrono::{DateTime, Local, Utc};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{h_flex, v_flex};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncBackendTab {
    LocalFolder,
    WebDav,
    GitRepo,
    AtelierServer,
}

impl SyncBackendTab {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalFolder => "local_folder",
            Self::WebDav => "webdav",
            Self::GitRepo => "git_repo",
            Self::AtelierServer => "atelier_server",
        }
    }

    pub fn from_config(s: &str) -> Self {
        if s.eq_ignore_ascii_case("atelier_server") {
            Self::AtelierServer
        } else if s.eq_ignore_ascii_case("webdav") {
            Self::WebDav
        } else if s.eq_ignore_ascii_case("git_repo") {
            Self::GitRepo
        } else {
            Self::LocalFolder
        }
    }
}

pub enum SyncAsyncEvent {
    Push {
        task_id: String,
        backend_label: String,
        target_label: String,
        file_count: usize,
        silent: bool,
        result: Result<SyncOutcome, String>,
    },
    Pull {
        task_id: String,
        backend_label: String,
        result: Result<(usize, String, String, DateTime<Utc>, bool), String>,
    },
    BackupExport {
        task_id: String,
        path_str: String,
        result: Result<usize, String>,
    },
    BackupRestore {
        task_id: String,
        from_conflict: bool,
        result: Result<(usize, bool), String>,
    },
}

pub struct SyncViewState {
    pub backend: SyncBackendTab,
    pub local_folder_input: Entity<InputState>,
    pub git_repo_input: Entity<InputState>,
    pub webdav_url_input: Entity<InputState>,
    pub webdav_user_input: Entity<InputState>,
    pub webdav_pass_input: Entity<InputState>,
    pub passphrase_input: Entity<InputState>,
    pub backup_path_input: Entity<InputState>,

    pub busy: bool,
    pub pending_pull_confirm: bool,
    pub pending_restore_confirm: bool,
    pub pending_conflict_restore_confirm: bool,
    pub status_msg: String,
    pub last_conflict_backup: Option<PathBuf>,
    pub last_conflict_meta: Option<(String, DateTime<Utc>, usize)>,
    pub last_summary: String,
    pub server: ServerSyncPanelState,

    async_tx: mpsc::Sender<SyncAsyncEvent>,
    async_rx: mpsc::Receiver<SyncAsyncEvent>,
    _subscriptions: Vec<Subscription>,
}

impl SyncViewState {
    pub fn new(
        paths: &AppPaths,
        config: &HostConfig,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> Self {
        let default_sync_dir = if config.sync.local_folder.trim().is_empty() {
            paths
                .data_dir
                .join("sync-folder")
                .to_string_lossy()
                .into_owned()
        } else {
            config.sync.local_folder.clone()
        };
        let default_backup = if config.sync.last_backup_path.trim().is_empty() {
            paths
                .data_dir
                .join("backups")
                .join(format!(
                    "atelier-backup-{}.atelier-sync",
                    Utc::now().format("%Y%m%d")
                ))
                .to_string_lossy()
                .into_owned()
        } else {
            config.sync.last_backup_path.clone()
        };

        let local_folder_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(default_sync_dir)
                .placeholder("iCloud / OneDrive / Syncthing 同步目录路径")
        });
        let default_git_dir = if config.sync.git_repo_dir.trim().is_empty() {
            paths
                .data_dir
                .join("git-sync")
                .to_string_lossy()
                .into_owned()
        } else {
            config.sync.git_repo_dir.clone()
        };
        let git_repo_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(default_git_dir)
                .placeholder("私有 Git 仓库本地目录（仅写入加密文件）")
        });
        let webdav_url_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder("https://dav.example.com/atelier/");
            if !config.sync.webdav_url.is_empty() {
                s = s.default_value(config.sync.webdav_url.clone());
            }
            s
        });
        let webdav_user_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("WebDAV 用户名");
            if !config.sync.webdav_username.is_empty() {
                s = s.default_value(config.sync.webdav_username.clone());
            }
            s
        });
        let webdav_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("WebDAV 密码（留空从保险库读取）")
        });
        let passphrase_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("端到端同步口令（留空从保险库读取）")
        });
        let backup_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(default_backup)
                .placeholder("备份文件路径")
        });

        let sub_pass = cx.subscribe_in(
            &passphrase_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.sync_save_passphrase_to_vault(window, cx);
                }
            },
        );
        let sub_dav_pw = cx.subscribe_in(
            &webdav_pass_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.sync_save_webdav_pass_to_vault(window, cx);
                }
            },
        );
        let sub_dir = cx.subscribe_in(
            &local_folder_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.sync_persist_profile_inputs(cx);
                    this.sync.status_msg = "已保存同步目录".into();
                    cx.notify();
                }
            },
        );
        let sub_git = cx.subscribe_in(
            &git_repo_input,
            window,
            |this, _, ev: &InputEvent, _, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.sync_persist_profile_inputs(cx);
                    this.sync.status_msg = "已保存 Git 同步仓库路径".into();
                    cx.notify();
                }
            },
        );

        let (async_tx, async_rx) = mpsc::channel();
        let backend = SyncBackendTab::from_config(&config.sync.backend);
        let last_summary = match config.sync.last_synced_at {
            Some(ts) => {
                let dev = config
                    .sync
                    .last_remote_device
                    .as_deref()
                    .unwrap_or(&config.sync.device_id);
                format!(
                    "上次同步 {} · {dev}",
                    ts.with_timezone(&Local).format("%m 月 %d 日 %H:%M")
                )
            }
            None => "尚未同步".into(),
        };

        let server = ServerSyncPanelState::new(config, window, cx);

        Self {
            backend,
            local_folder_input,
            git_repo_input,
            webdav_url_input,
            webdav_user_input,
            webdav_pass_input,
            passphrase_input,
            backup_path_input,
            busy: false,
            pending_pull_confirm: false,
            pending_restore_confirm: false,
            pending_conflict_restore_confirm: false,
            status_msg: "就绪".into(),
            last_conflict_backup: None,
            last_conflict_meta: None,
            last_summary,
            server,
            async_tx,
            async_rx,
            _subscriptions: vec![sub_pass, sub_dav_pw, sub_dir, sub_git],
        }
    }

    pub fn clear_pending_confirms(&mut self) {
        self.pending_pull_confirm = false;
        self.pending_restore_confirm = false;
        self.pending_conflict_restore_confirm = false;
    }

    pub fn refresh_inputs_from_config(
        &mut self,
        config: &HostConfig,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.backend = SyncBackendTab::from_config(&config.sync.backend);
        if !config.sync.local_folder.is_empty() {
            let v = config.sync.local_folder.clone();
            self.local_folder_input
                .update(cx, |i, cx| i.set_value(v, window, cx));
        }
        if !config.sync.git_repo_dir.is_empty() {
            let v = config.sync.git_repo_dir.clone();
            self.git_repo_input
                .update(cx, |i, cx| i.set_value(v, window, cx));
        }
        let u = config.sync.webdav_url.clone();
        self.webdav_url_input
            .update(cx, |i, cx| i.set_value(u, window, cx));
        let user = config.sync.webdav_username.clone();
        self.webdav_user_input
            .update(cx, |i, cx| i.set_value(user, window, cx));
        if !config.sync.last_backup_path.is_empty() {
            let bp = config.sync.last_backup_path.clone();
            self.backup_path_input
                .update(cx, |i, cx| i.set_value(bp, window, cx));
        }
        if !config.sync.server_url.is_empty() {
            let su = config.sync.server_url.clone();
            self.server
                .server_url_input
                .update(cx, |i, cx| i.set_value(su, window, cx));
        }
        if !config.sync.server_email.is_empty() {
            let em = config.sync.server_email.clone();
            self.server
                .server_email_input
                .update(cx, |i, cx| i.set_value(em, window, cx));
        }
        if !config.sync.share_base_url.is_empty() {
            let sb = config.sync.share_base_url.clone();
            self.server
                .share_base_url_input
                .update(cx, |i, cx| i.set_value(sb, window, cx));
        }
    }
}

/// Resolves a secret under `SecretScope::Sync` from Vault without leaking plaintext into config/logs.
pub fn fetch_sync_secret_from_vault(
    vault: &Arc<Mutex<VaultManager>>,
    secret_id: &str,
) -> Result<Zeroizing<String>, String> {
    let mut v = vault.lock().map_err(|_| "保险库暂不可用".to_string())?;
    v.check_idle_lock();
    if v.is_locked() {
        let _ = v.try_auto_unlock_with_os_keyring();
    }
    if v.is_locked() {
        return Err("保险库已锁定，请先在「设置 → 保险库」解锁".into());
    }
    let meta = v
        .peek_metadata()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|m| m.id == secret_id)
        .ok_or_else(|| "保险库中未找到对应同步凭据".to_string())?;
    if meta.scope != SecretScope::Sync {
        return Err(format!(
            "权限拒绝：该凭据属于 {}，不能用于同步",
            meta.scope.label()
        ));
    }
    let val = v
        .get_secret_for_host(secret_id)
        .map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(val.expose().to_owned()))
}

/// Saves a sync-scoped secret (passphrase or WebDAV password) into Vault.
pub fn store_sync_secret_in_vault(
    vault: &Arc<Mutex<VaultManager>>,
    existing_id: Option<String>,
    label: &str,
    plaintext: String,
) -> Result<String, String> {
    let mut v = vault.lock().map_err(|_| "保险库暂不可用".to_string())?;
    v.check_idle_lock();
    if v.is_locked() {
        let _ = v.try_auto_unlock_with_os_keyring();
    }
    if v.is_locked() {
        return Err("保险库已锁定，请先在「设置 → 保险库」解锁".into());
    }
    let meta = v
        .put_secret(
            existing_id,
            label.to_string(),
            SecretScope::Sync,
            SecretValue::new(plaintext),
        )
        .map_err(|e| format!("写入保险库失败：{e}"))?;
    Ok(meta.id)
}

impl AtelierApp {
    fn sync_persist_profile_inputs(&mut self, cx: &Context<Self>) {
        self.config.sync.backend = self.sync.backend.as_str().into();
        self.config.sync.local_folder = self
            .sync
            .local_folder_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        self.config.sync.git_repo_dir = self
            .sync
            .git_repo_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        self.config.sync.webdav_url = self
            .sync
            .webdav_url_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        self.config.sync.webdav_username = self
            .sync
            .webdav_user_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        self.config.sync.last_backup_path = self
            .sync
            .backup_path_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        self.save_config();
    }

    fn resolve_sync_passphrase(&self, cx: &Context<Self>) -> Result<Zeroizing<String>, String> {
        let typed = self
            .sync
            .passphrase_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if !typed.is_empty() {
            if typed.len() < 4 {
                return Err("同步口令至少需要 4 位字符".into());
            }
            return Ok(Zeroizing::new(typed));
        }
        if let Some(sec_id) = self.config.sync.passphrase_secret_id.as_deref() {
            return fetch_sync_secret_from_vault(&self.vault, sec_id);
        }
        Err("请输入同步口令，或先将口令存入保险库".into())
    }

    fn resolve_webdav_password(&self, cx: &Context<Self>) -> Result<Zeroizing<String>, String> {
        let typed = self
            .sync
            .webdav_pass_input
            .read(cx)
            .value()
            .replace(['\r', '\n'], "");
        if !typed.is_empty() {
            return Ok(Zeroizing::new(typed));
        }
        if let Some(sec_id) = self.config.sync.webdav_password_secret_id.as_deref() {
            return fetch_sync_secret_from_vault(&self.vault, sec_id);
        }
        Err("请输入 WebDAV 密码，或先将其存入保险库".into())
    }

    pub fn sync_save_passphrase_to_vault(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let raw = self
            .sync
            .passphrase_input
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if raw.len() < 4 {
            self.sync.status_msg = "请先输入至少 4 位同步口令".into();
            cx.notify();
            return;
        }
        match store_sync_secret_in_vault(
            &self.vault,
            self.config.sync.passphrase_secret_id.clone(),
            "端到端同步口令",
            raw,
        ) {
            Ok(id) => {
                self.config.sync.passphrase_secret_id = Some(id);
                self.save_config();
                self.sync_vault_state();
                self.sync
                    .passphrase_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.sync.status_msg = "同步口令已存入保险库，后续留空即可自动读取".into();
            }
            Err(err) => self.sync.status_msg = err,
        }
        cx.notify();
    }

    pub fn sync_save_webdav_pass_to_vault(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let raw = self
            .sync
            .webdav_pass_input
            .read(cx)
            .value()
            .replace(['\r', '\n'], "");
        if raw.is_empty() {
            self.sync.status_msg = "请先输入 WebDAV 密码".into();
            cx.notify();
            return;
        }
        match store_sync_secret_in_vault(
            &self.vault,
            self.config.sync.webdav_password_secret_id.clone(),
            "WebDAV 同步密码",
            raw,
        ) {
            Ok(id) => {
                self.config.sync.webdav_password_secret_id = Some(id);
                self.save_config();
                self.sync_vault_state();
                self.sync
                    .webdav_pass_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                self.sync.status_msg = "WebDAV 密码已存入保险库".into();
            }
            Err(err) => self.sync.status_msg = err,
        }
        cx.notify();
    }

    /// Drains background Sync & Backup completion events, reloading `HostConfig` and live module
    /// stores from disk after any Pull / Restore so stale memory NEVER clobbers pulled files!
    pub fn drain_sync_events(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let mut changed = self.drain_server_sync_events(window, cx);
        let mut events = Vec::new();
        while let Ok(ev) = self.sync.async_rx.try_recv() {
            events.push(ev);
        }
        for ev in events {
            changed = true;
            self.sync.busy = false;
            match ev {
                SyncAsyncEvent::Push {
                    task_id,
                    backend_label,
                    target_label,
                    file_count,
                    silent,
                    result,
                } => match result {
                    Ok(out) => {
                        self.config.sync.last_synced_at = Some(out.timestamp);
                        self.config.sync.last_remote_device =
                            Some(self.config.sync.device_id.clone());
                        self.save_config();
                        self.sync.last_conflict_meta = out
                            .conflict_backup
                            .as_ref()
                            .and_then(|p| inspect_envelope_meta(p).ok());
                        self.sync.last_conflict_backup = out.conflict_backup.clone();
                        self.sync.pending_conflict_restore_confirm = false;
                        let local_ts = out.timestamp.with_timezone(&Local);
                        let conflict_note = out
                            .conflict_backup
                            .as_ref()
                            .map(|_| " · 检测到另一台设备的新版本，已自动保留加密冲突副本")
                            .unwrap_or("");
                        let msg = format!(
                            "{backend_label}推送完成：{file_count} 项配置（{} 字节，{}）至 {target_label}{conflict_note}",
                            format_thousands(out.bytes),
                            local_ts.format("%H:%M")
                        );
                        self.sync.status_msg = msg.clone();
                        self.sync.last_summary = format!(
                            "上次同步 {} · {}",
                            local_ts.format("%m 月 %d 日 %H:%M"),
                            self.config.sync.device_id
                        );
                        if !silent {
                            self.set_status_banner(msg.clone());
                        }
                        self.tasks
                            .update_task(&task_id, TaskStatus::Completed, Some(msg));
                    }
                    Err(err) => {
                        let msg = format!("{backend_label}推送失败：{err}");
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(err), None);
                    }
                },
                SyncAsyncEvent::Pull {
                    task_id,
                    backend_label,
                    result,
                } => match result {
                    Ok((count, dev, os, ts, vault_updated)) => {
                        let remote_label = format!("{dev} ({os})");
                        self.reload_after_sync_or_restore(
                            Some(ts),
                            Some(remote_label),
                            vault_updated,
                            window,
                            cx,
                        );
                        let local_ts = ts.with_timezone(&Local);
                        let vault_note = if vault_updated {
                            "；保险库已同步更新，如已锁请重新解锁"
                        } else {
                            ""
                        };
                        let msg = format!(
                            "{backend_label}拉取成功，已更新并重载 {count} 项本机配置（来源 {dev}，旧文件已留存 .bak 备份{vault_note}）"
                        );
                        self.sync.status_msg = msg.clone();
                        self.sync.last_summary = format!(
                            "上次同步 {} · 来源 {dev}",
                            local_ts.format("%m 月 %d 日 %H:%M")
                        );
                        self.set_status_banner(msg.clone());
                        self.tasks
                            .update_task(&task_id, TaskStatus::Completed, Some(msg));
                    }
                    Err(err) => {
                        let msg = format!("{backend_label}拉取失败：{err}");
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(err), None);
                    }
                },
                SyncAsyncEvent::BackupExport {
                    task_id,
                    path_str,
                    result,
                } => match result {
                    Ok(bytes) => {
                        let msg = format!(
                            "已导出加密备份（{} 字节）至 {path_str}",
                            format_thousands(bytes)
                        );
                        self.sync.status_msg = msg.clone();
                        self.set_status_banner(msg.clone());
                        self.tasks
                            .update_task(&task_id, TaskStatus::Completed, Some(msg));
                    }
                    Err(err) => {
                        let msg = format!("导出备份失败：{err}");
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(err), None);
                    }
                },
                SyncAsyncEvent::BackupRestore {
                    task_id,
                    from_conflict,
                    result,
                } => match result {
                    Ok((count, vault_updated)) => {
                        self.reload_after_sync_or_restore(None, None, vault_updated, window, cx);
                        if from_conflict {
                            self.sync.last_conflict_backup = None;
                            self.sync.last_conflict_meta = None;
                            self.sync.pending_conflict_restore_confirm = false;
                        }
                        let src = if from_conflict { "冲突副本" } else { "加密备份" };
                        let msg = format!("已从{src}恢复并重载 {count} 项本机配置（旧配置已自动留存 .bak 备份）");
                        self.sync.status_msg = msg.clone();
                        self.set_status_banner(msg.clone());
                        self.tasks
                            .update_task(&task_id, TaskStatus::Completed, Some(msg));
                    }
                    Err(err) => {
                        let msg = format!("恢复失败（请核对备份路径与口令）：{err}");
                        self.sync.status_msg = msg.clone();
                        self.tasks
                            .update_task(&task_id, TaskStatus::Failed(err), None);
                    }
                },
            }
        }
        changed
    }

    /// Background push used by both manual "立即同步" and periodic auto-sync (zero UI-thread Argon2id).
    pub fn sync_push_now(&mut self, cx: &mut Context<Self>) {
        self.sync_push_internal(false, cx);
    }

    /// Silent periodic background push (supports LocalFolder, GitRepo, AND WebDAV).
    pub fn sync_push_auto_background(&mut self, cx: &mut Context<Self>) {
        self.sync_push_internal(true, cx);
    }

    fn sync_push_internal(&mut self, silent: bool, cx: &mut Context<Self>) {
        if self.sync.busy {
            return;
        }
        if self.sync.backend == SyncBackendTab::AtelierServer {
            self.server_sync_now(silent, None, cx);
            return;
        }
        if !silent {
            self.sync.clear_pending_confirms();
            self.sync_persist_profile_inputs(cx);
        }
        let pass = match self.resolve_sync_passphrase(cx) {
            Ok(p) => p,
            Err(e) => {
                if !silent {
                    self.sync.status_msg = e;
                    cx.notify();
                }
                return;
            }
        };

        let backend = self.sync.backend;
        let data_dir = self.paths.data_dir.clone();
        let device_id = self.config.sync.device_id.clone();
        let last_synced_at = self.config.sync.last_synced_at;
        let tx = self.sync.async_tx.clone();
        let wake = self.wake_notify.clone();

        match backend {
            SyncBackendTab::LocalFolder => {
                let dir_str = self.config.sync.local_folder.clone();
                if dir_str.is_empty() {
                    if !silent {
                        self.sync.status_msg = "请填写本地同步目录路径".into();
                        cx.notify();
                    }
                    return;
                }
                let tid = self
                    .tasks
                    .push_task("atelier-sync", "推送端到端加密快照", dir_str.clone());
                self.tasks
                    .update_task(&tid, TaskStatus::Running { percent: 30 }, None);
                self.sync.busy = true;
                if !silent {
                    self.sync.status_msg = "正在后台加密并推送快照至网盘目录…".into();
                }
                std::thread::spawn(move || {
                    let res = SyncSnapshot::collect_from_data_dir(&data_dir, device_id)
                        .map_err(|e| format!("采集本地配置失败：{e}"))
                        .and_then(|snap| {
                            let file_count = snap.files.len();
                            push_to_local_folder(Path::new(&dir_str), &snap, &pass, last_synced_at)
                                .map(|out| (file_count, out))
                                .map_err(|e| e.to_string())
                        });
                    let (file_count, outcome) = match res {
                        Ok((cnt, out)) => (cnt, Ok(out)),
                        Err(err) => (0, Err(err)),
                    };
                    let _ = tx.send(SyncAsyncEvent::Push {
                        task_id: tid,
                        backend_label: "网盘目录".into(),
                        target_label: dir_str,
                        file_count,
                        silent,
                        result: outcome,
                    });
                    wake.notify_waiters();
                });
                cx.notify();
            }
            SyncBackendTab::GitRepo => {
                let dir_str = self.config.sync.git_repo_dir.clone();
                if dir_str.is_empty() {
                    if !silent {
                        self.sync.status_msg = "请填写私有 Git 仓库目录路径".into();
                        cx.notify();
                    }
                    return;
                }
                let tid = self
                    .tasks
                    .push_task("atelier-sync", "推送加密快照到 Git 目录", dir_str.clone());
                self.tasks
                    .update_task(&tid, TaskStatus::Running { percent: 30 }, None);
                self.sync.busy = true;
                if !silent {
                    self.sync.status_msg = "正在后台加密并写入 Git 同步目录…".into();
                }
                std::thread::spawn(move || {
                    let res = SyncSnapshot::collect_from_data_dir(&data_dir, device_id)
                        .map_err(|e| format!("采集本地配置失败：{e}"))
                        .and_then(|snap| {
                            let file_count = snap.files.len();
                            push_to_git_repo_dir(Path::new(&dir_str), &snap, &pass, last_synced_at)
                                .map(|out| (file_count, out))
                                .map_err(|e| e.to_string())
                        });
                    let (file_count, outcome) = match res {
                        Ok((cnt, out)) => (cnt, Ok(out)),
                        Err(err) => (0, Err(err)),
                    };
                    let _ = tx.send(SyncAsyncEvent::Push {
                        task_id: tid,
                        backend_label: "Git 目录".into(),
                        target_label: dir_str,
                        file_count,
                        silent,
                        result: outcome,
                    });
                    wake.notify_waiters();
                });
                cx.notify();
            }
            SyncBackendTab::WebDav => {
                let url = self.config.sync.webdav_url.clone();
                let user = self.config.sync.webdav_username.clone();
                if url.is_empty() {
                    if !silent {
                        self.sync.status_msg = "请填写 WebDAV 地址".into();
                        cx.notify();
                    }
                    return;
                }
                let webdav_pw = match self.resolve_webdav_password(cx) {
                    Ok(p) => p,
                    Err(e) => {
                        if !silent {
                            self.sync.status_msg = e;
                            cx.notify();
                        }
                        return;
                    }
                };
                let tid = self
                    .tasks
                    .push_task("atelier-sync", "WebDAV 加密推送", url.clone());
                self.tasks
                    .update_task(&tid, TaskStatus::Running { percent: 35 }, None);
                self.sync.busy = true;
                if !silent {
                    self.sync.status_msg = "正在检查远端冲突并加密推送到 WebDAV…".into();
                }
                let net = self.config.network.to_ai_client_config();
                let conflict_dir = self.paths.data_dir.join("sync-conflicts");
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("sync webdav push rt");
                    let res = SyncSnapshot::collect_from_data_dir(&data_dir, device_id)
                        .map_err(|e| format!("采集本地配置失败：{e}"))
                        .and_then(|snap| {
                            let file_count = snap.files.len();
                            rt.block_on(async move {
                                push_to_webdav_checked(
                                    &url,
                                    &user,
                                    &webdav_pw,
                                    &net,
                                    &snap,
                                    &pass,
                                    last_synced_at,
                                    Some(conflict_dir.as_path()),
                                )
                                .await
                                .map(|o| (file_count, o))
                                .map_err(|e| e.to_string())
                            })
                        });
                    let (file_count, outcome) = match res {
                        Ok((cnt, out)) => (cnt, Ok(out)),
                        Err(err) => (0, Err(err)),
                    };
                    let _ = tx.send(SyncAsyncEvent::Push {
                        task_id: tid,
                        backend_label: "WebDAV".into(),
                        target_label: "WebDAV".into(),
                        file_count,
                        silent,
                        result: outcome,
                    });
                    wake.notify_waiters();
                });
                cx.notify();
            }
            SyncBackendTab::AtelierServer => {}
        }
    }

    pub fn sync_pull_now(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy {
            return;
        }
        if self.sync.backend == SyncBackendTab::AtelierServer {
            self.server_sync_now(false, None, cx);
            return;
        }
        if !self.sync.pending_pull_confirm {
            self.sync.pending_pull_confirm = true;
            self.sync.pending_restore_confirm = false;
            self.sync.pending_conflict_restore_confirm = false;
            self.sync.status_msg =
                "拉取将覆盖本机配置并自动重载工作台（旧文件保留 .bak 备份），请再次点击「确认拉取」"
                    .into();
            cx.notify();
            return;
        }
        self.sync.pending_pull_confirm = false;
        self.sync_persist_profile_inputs(cx);
        let pass = match self.resolve_sync_passphrase(cx) {
            Ok(p) => p,
            Err(e) => {
                self.sync.status_msg = e;
                cx.notify();
                return;
            }
        };

        let data_dir = self.paths.data_dir.clone();
        let tx = self.sync.async_tx.clone();
        let wake = self.wake_notify.clone();

        match self.sync.backend {
            SyncBackendTab::LocalFolder => {
                let dir_str = self.config.sync.local_folder.clone();
                if dir_str.is_empty() {
                    self.sync.status_msg = "请填写本地同步目录路径".into();
                    cx.notify();
                    return;
                }
                let tid = self
                    .tasks
                    .push_task("atelier-sync", "拉取端到端加密快照", dir_str.clone());
                self.tasks
                    .update_task(&tid, TaskStatus::Running { percent: 30 }, None);
                self.sync.busy = true;
                self.sync.status_msg = "正在后台解密并恢复网盘快照…".into();
                std::thread::spawn(move || {
                    let res = pull_from_local_folder(Path::new(&dir_str), &pass)
                        .map_err(|e| e.to_string())
                        .and_then(|snap| {
                            let vault_updated = snap.files.contains_key("vault.enc");
                            let count = snap
                                .apply_to_data_dir(&data_dir)
                                .map_err(|e| format!("写入本地目录失败：{e}"))?;
                            Ok((count, snap.device_id, snap.device_os, snap.updated_at, vault_updated))
                        });
                    let _ = tx.send(SyncAsyncEvent::Pull {
                        task_id: tid,
                        backend_label: "网盘目录".into(),
                        result: res,
                    });
                    wake.notify_waiters();
                });
                cx.notify();
            }
            SyncBackendTab::GitRepo => {
                let dir_str = self.config.sync.git_repo_dir.clone();
                if dir_str.is_empty() {
                    self.sync.status_msg = "请填写私有 Git 仓库目录路径".into();
                    cx.notify();
                    return;
                }
                let tid = self
                    .tasks
                    .push_task("atelier-sync", "从 Git 目录拉取加密快照", dir_str.clone());
                self.tasks
                    .update_task(&tid, TaskStatus::Running { percent: 30 }, None);
                self.sync.busy = true;
                self.sync.status_msg = "正在后台解密并恢复 Git 快照…".into();
                std::thread::spawn(move || {
                    let res = pull_from_git_repo_dir(Path::new(&dir_str), &pass)
                        .map_err(|e| e.to_string())
                        .and_then(|snap| {
                            let vault_updated = snap.files.contains_key("vault.enc");
                            let count = snap
                                .apply_to_data_dir(&data_dir)
                                .map_err(|e| format!("写入本地目录失败：{e}"))?;
                            Ok((count, snap.device_id, snap.device_os, snap.updated_at, vault_updated))
                        });
                    let _ = tx.send(SyncAsyncEvent::Pull {
                        task_id: tid,
                        backend_label: "Git 目录".into(),
                        result: res,
                    });
                    wake.notify_waiters();
                });
                cx.notify();
            }
            SyncBackendTab::WebDav => {
                let url = self.config.sync.webdav_url.clone();
                let user = self.config.sync.webdav_username.clone();
                if url.is_empty() {
                    self.sync.status_msg = "请填写 WebDAV 地址".into();
                    cx.notify();
                    return;
                }
                let webdav_pw = match self.resolve_webdav_password(cx) {
                    Ok(p) => p,
                    Err(e) => {
                        self.sync.status_msg = e;
                        cx.notify();
                        return;
                    }
                };
                let tid = self
                    .tasks
                    .push_task("atelier-sync", "WebDAV 加密拉取", url.clone());
                self.tasks
                    .update_task(&tid, TaskStatus::Running { percent: 35 }, None);
                self.sync.busy = true;
                self.sync.status_msg = "正在从 WebDAV 拉取并解密快照…".into();
                let net = self.config.network.to_ai_client_config();
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("sync webdav pull rt");
                    let res = rt.block_on(async move {
                        let snap = pull_from_webdav(&url, &user, &webdav_pw, &net, &pass)
                            .await
                            .map_err(|e| e.to_string())?;
                        let vault_updated = snap.files.contains_key("vault.enc");
                        let count = snap
                            .apply_to_data_dir(&data_dir)
                            .map_err(|e| e.to_string())?;
                        Ok((count, snap.device_id, snap.device_os, snap.updated_at, vault_updated))
                    });
                    let _ = tx.send(SyncAsyncEvent::Pull {
                        task_id: tid,
                        backend_label: "WebDAV".into(),
                        result: res,
                    });
                    wake.notify_waiters();
                });
                cx.notify();
            }
            SyncBackendTab::AtelierServer => {}
        }
    }

    pub fn sync_export_backup(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy {
            return;
        }
        self.sync_persist_profile_inputs(cx);
        let pass = match self.resolve_sync_passphrase(cx) {
            Ok(p) => p,
            Err(e) => {
                self.sync.status_msg = e;
                cx.notify();
                return;
            }
        };
        let path_str = self.config.sync.last_backup_path.clone();
        if path_str.is_empty() {
            self.sync.status_msg = "请填写备份包输出路径".into();
            cx.notify();
            return;
        }
        let tid = self
            .tasks
            .push_task("atelier-sync", "导出整库加密备份", path_str.clone());
        self.tasks
            .update_task(&tid, TaskStatus::Running { percent: 30 }, None);
        self.sync.busy = true;
        self.sync.status_msg = "正在后台加密导出整库备份…".into();
        let data_dir = self.paths.data_dir.clone();
        let device_id = self.config.sync.device_id.clone();
        let tx = self.sync.async_tx.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let res = export_encrypted_backup(&data_dir, Path::new(&path_str), &device_id, &pass)
                .map_err(|e| e.to_string());
            let _ = tx.send(SyncAsyncEvent::BackupExport {
                task_id: tid,
                path_str,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }

    pub fn sync_restore_backup(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy {
            return;
        }
        if !self.sync.pending_restore_confirm {
            self.sync.pending_restore_confirm = true;
            self.sync.pending_pull_confirm = false;
            self.sync.pending_conflict_restore_confirm = false;
            self.sync.status_msg =
                "恢复将覆盖本机配置并重载工作台（自动保留旧配置备份），请再次点击「确认恢复」执行"
                    .into();
            cx.notify();
            return;
        }
        self.sync.pending_restore_confirm = false;
        self.sync_persist_profile_inputs(cx);
        let pass = match self.resolve_sync_passphrase(cx) {
            Ok(p) => p,
            Err(e) => {
                self.sync.status_msg = e;
                cx.notify();
                return;
            }
        };
        let path_str = self.config.sync.last_backup_path.clone();
        if path_str.is_empty() {
            self.sync.status_msg = "请填写要恢复的备份包路径".into();
            cx.notify();
            return;
        }
        self.spawn_restore_file(PathBuf::from(path_str), false, pass, cx);
    }

    pub fn sync_restore_conflict_backup(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy {
            return;
        }
        let Some(conflict_path) = self.sync.last_conflict_backup.clone() else {
            return;
        };
        if !self.sync.pending_conflict_restore_confirm {
            self.sync.pending_conflict_restore_confirm = true;
            self.sync.pending_pull_confirm = false;
            self.sync.pending_restore_confirm = false;
            self.sync.status_msg =
                "将使用该冲突副本覆盖当前本机配置（自动保留 .bak 备份），请再次点击「确认恢复副本」"
                    .into();
            cx.notify();
            return;
        }
        self.sync.pending_conflict_restore_confirm = false;
        let pass = match self.resolve_sync_passphrase(cx) {
            Ok(p) => p,
            Err(e) => {
                self.sync.status_msg = e;
                cx.notify();
                return;
            }
        };
        self.spawn_restore_file(conflict_path, true, pass, cx);
    }

    fn spawn_restore_file(
        &mut self,
        file_path: PathBuf,
        from_conflict: bool,
        pass: Zeroizing<String>,
        cx: &mut Context<Self>,
    ) {
        let tid = self.tasks.push_task(
            "atelier-sync",
            if from_conflict {
                "恢复同步冲突副本"
            } else {
                "从加密备份恢复"
            },
            file_path.display().to_string(),
        );
        self.tasks
            .update_task(&tid, TaskStatus::Running { percent: 30 }, None);
        self.sync.busy = true;
        self.sync.status_msg = "正在后台解密并恢复本机配置…".into();
        let data_dir = self.paths.data_dir.clone();
        let tx = self.sync.async_tx.clone();
        let wake = self.wake_notify.clone();
        std::thread::spawn(move || {
            let res = std::fs::read(&file_path)
                .map_err(|e| e.to_string())
                .and_then(|raw| {
                    atelier_sync::decrypt_snapshot(&raw, &pass)
                        .map_err(|e| e.to_string())
                        .and_then(|snap| {
                            let vault_updated = snap.files.contains_key("vault.enc");
                            let count = snap
                                .apply_to_data_dir(&data_dir)
                                .map_err(|e| e.to_string())?;
                            Ok((count, vault_updated))
                        })
                });
            let _ = tx.send(SyncAsyncEvent::BackupRestore {
                task_id: tid,
                from_conflict,
                result: res,
            });
            wake.notify_waiters();
        });
        cx.notify();
    }
}

pub fn render_sync_tab(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let syncable = SyncSnapshot::inspect_syncable_files(&app.paths.data_dir);
    let pass_bound = app.config.sync.passphrase_secret_id.as_deref();
    let webdav_pw_bound = app.config.sync.webdav_password_secret_id.as_deref();

    // Device-to-device visual diagram (`.sync` from `settings.html`)
    let local_os = if cfg!(target_os = "macos") {
        "这台 Mac"
    } else if cfg!(target_os = "windows") {
        "这台 Windows"
    } else {
        "本机"
    };
    let remote_name = if app.sync.backend == SyncBackendTab::AtelierServer {
        if app.config.sync.is_server_bound() && !app.config.sync.server_email.is_empty() {
            app.config.sync.server_email.clone()
        } else {
            "云端服务端".into()
        }
    } else {
        app.config
            .sync
            .last_remote_device
            .clone()
            .unwrap_or_else(|| "另一台电脑".into())
    };
    let sync_stamp = app
        .config
        .sync
        .last_synced_at
        .map(|ts| ts.with_timezone(&Local).format("%m 月 %d 日 %H:%M").to_string())
        .unwrap_or_else(|| "端到端加密".into());

    let device_header = h_flex()
        .flex_none()
        .w_full()
        .px(px(32.0))
        .py(px(28.0))
        .items_center()
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .gap(px(12.0))
                .items_center()
                .child(icon_24(Icon::Laptop, pal.text_2))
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
                                .truncate()
                                .child(local_os),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(format!("{} · 当前设备", app.config.sync.device_id)),
                        ),
                ),
        )
        .child(
            h_flex()
                .flex_none()
                .w(px(200.0))
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w(px(16.0))
                        .h(px(1.0))
                        .border_t_1()
                        .border_dashed()
                        .border_color(pal.text_1.opacity(0.28)),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .px(px(12.0))
                        .gap(px(6.0))
                        .items_center()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(icon_14(Icon::Lock, pal.text_3))
                        .child(div().whitespace_nowrap().child(sync_stamp)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(16.0))
                        .h(px(1.0))
                        .border_t_1()
                        .border_dashed()
                        .border_color(pal.text_1.opacity(0.28)),
                ),
        )
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .gap(px(12.0))
                .items_center()
                .justify_end()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .items_end()
                        .child(
                            div()
                                .w_full()
                                .text_right()
                                .text_size(px(13.0))
                                .line_height(px(20.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .truncate()
                                .child(remote_name),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_right()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(match app.sync.backend {
                                    SyncBackendTab::WebDav => "经 WebDAV 同步",
                                    SyncBackendTab::GitRepo => "经私有 Git 目录同步",
                                    SyncBackendTab::LocalFolder => "经网盘目录同步",
                                    SyncBackendTab::AtelierServer => "经零知识服务端保留",
                                }),
                        ),
                )
                .child(icon_24(Icon::Laptop, pal.text_2)),
        );

    let backend_seg = seg_container(pal)
        .child(
            seg_item(
                "sync-be-local",
                "网盘目录",
                app.sync.backend == SyncBackendTab::LocalFolder,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sync.backend = SyncBackendTab::LocalFolder;
                this.config.sync.backend = SyncBackendTab::LocalFolder.as_str().into();
                this.save_config();
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "sync-be-dav",
                "WebDAV",
                app.sync.backend == SyncBackendTab::WebDav,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sync.backend = SyncBackendTab::WebDav;
                this.config.sync.backend = SyncBackendTab::WebDav.as_str().into();
                this.save_config();
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "sync-be-git",
                "Git 目录",
                app.sync.backend == SyncBackendTab::GitRepo,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sync.backend = SyncBackendTab::GitRepo;
                this.config.sync.backend = SyncBackendTab::GitRepo.as_str().into();
                this.save_config();
                cx.notify();
            })),
        )
        .child(
            seg_item(
                "sync-be-server",
                "服务端保留",
                app.sync.backend == SyncBackendTab::AtelierServer,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.sync.backend = SyncBackendTab::AtelierServer;
                this.config.sync.backend = SyncBackendTab::AtelierServer.as_str().into();
                this.save_config();
                if this.config.sync.is_server_bound() {
                    this.server_refresh_dashboard(cx);
                }
                cx.notify();
            })),
        );

    let backend_fields: AnyElement = match app.sync.backend {
        SyncBackendTab::LocalFolder => h_flex()
            .w_full()
            .gap(px(8.0))
            .items_center()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(v3_input(&app.sync.local_folder_input, pal.bg_1, true)),
            )
            .child(
                browse_icon_btn("sync-browse-dir", "选择本地同步目录", pal).on_click(cx.listener(
                    |_this, _, window, cx| {
                        ui::pick_directory_for(
                            "选择本地云盘或同步目录",
                            window,
                            cx,
                            |this, dir, window, cx| {
                                let p = dir.display().to_string();
                                this.sync
                                    .local_folder_input
                                    .update(cx, |i, cx| i.set_value(p, window, cx));
                                this.sync_persist_profile_inputs(cx);
                                this.sync.status_msg = "已选择并保存同步目录".into();
                                cx.notify();
                            },
                        );
                    },
                )),
            )
            .child(
                v3_btn("sync-save-dir", "保存路径", None, BtnKind::Secondary, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.sync_persist_profile_inputs(cx);
                        this.sync.status_msg = "已保存同步目录".into();
                        cx.notify();
                    })),
            )
            .into_any_element(),
        SyncBackendTab::GitRepo => h_flex()
            .w_full()
            .gap(px(8.0))
            .items_center()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(v3_input(&app.sync.git_repo_input, pal.bg_1, true)),
            )
            .child(
                browse_icon_btn("sync-browse-git", "选择本地 Git 仓库目录", pal).on_click(
                    cx.listener(|_this, _, window, cx| {
                        ui::pick_directory_for(
                            "选择私有 Git 仓库目录",
                            window,
                            cx,
                            |this, dir, window, cx| {
                                let p = dir.display().to_string();
                                this.sync
                                    .git_repo_input
                                    .update(cx, |i, cx| i.set_value(p, window, cx));
                                this.sync_persist_profile_inputs(cx);
                                this.sync.status_msg = "已选择并保存 Git 同步仓库路径".into();
                                cx.notify();
                            },
                        );
                    }),
                ),
            )
            .child(
                v3_btn("sync-save-git", "保存路径", None, BtnKind::Secondary, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.sync_persist_profile_inputs(cx);
                        this.sync.status_msg = "已保存 Git 同步仓库路径".into();
                        cx.notify();
                    })),
            )
            .into_any_element(),
        SyncBackendTab::WebDav => v_flex()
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
                            .child(v3_input(&app.sync.webdav_url_input, pal.bg_1, true)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(160.0))
                            .child(v3_input(&app.sync.webdav_user_input, pal.bg_1, false)),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap(px(8.0))
                    .items_center()
                    .child(
                        div().flex_1().min_w_0().child(
                            v3_input(&app.sync.webdav_pass_input, pal.bg_1, false)
                                .mask_toggle(),
                        ),
                    )
                    .child(
                        v3_btn(
                            "sync-save-dav-pw",
                            if webdav_pw_bound.is_some() {
                                "更新密码"
                            } else {
                                "存保险库"
                            },
                            None,
                            BtnKind::Secondary,
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.sync_save_webdav_pass_to_vault(window, cx);
                        })),
                    )
                    .child(
                        v3_btn("sync-save-dav", "保存", None, BtnKind::Secondary, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.sync_persist_profile_inputs(cx);
                                this.sync.status_msg = "已保存 WebDAV 配置".into();
                                cx.notify();
                            })),
                    ),
            )
            .into_any_element(),
        SyncBackendTab::AtelierServer => render_server_backend_fields(app, pal, cx),
    };

    let is_server = app.sync.backend == SyncBackendTab::AtelierServer;
    let auto_mins = app.config.sync.auto_sync_interval_mins;
    let main_card = settings_card(pal)
        .child(device_header)
        .child(
            kv_row_top("同步方式", false, pal).child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(8.0))
                    .child(h_flex().items_center().child(backend_seg))
                    .child(backend_fields),
            ),
        )
        .when(!is_server, |el| {
            el.child(
                kv_row_top("同步口令", false, pal).child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(6.0))
                        .child(
                            h_flex()
                                .w_full()
                                .gap(px(8.0))
                                .items_center()
                                .child(
                                    div().flex_1().min_w_0().child(
                                        v3_input(&app.sync.passphrase_input, pal.bg_1, false)
                                            .mask_toggle(),
                                    ),
                                )
                                .child(
                                    v3_btn(
                                        "sync-save-pass",
                                        if pass_bound.is_some() {
                                            "更新口令"
                                        } else {
                                            "存保险库"
                                        },
                                        None,
                                        BtnKind::Secondary,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.sync_save_passphrase_to_vault(window, cx);
                                    })),
                                ),
                        )
                        .when(pass_bound.is_some(), |el| {
                            el.child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_3)
                                    .child("已保存在保险库中，留空即可自动读取"),
                            )
                        }),
                ),
            )
        })
        .child(
            kv_row("冲突与同步", false, pal)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(div().text_color(pal.text_1).child(
                            if app.sync.last_conflict_backup.is_some() {
                                "发现冲突，已自动保留双方副本"
                            } else {
                                "没有冲突"
                            },
                        ))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .truncate()
                                .child(format!(
                                    "{} · 冲突时自动保留加密副本",
                                    app.sync.last_summary
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap(px(8.0))
                        .items_center()
                        .child(
                            v3_btn(
                                "sync-push",
                                if app.sync.busy { "同步中" } else { "立即同步" },
                                Some(Icon::Sync),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .when(app.sync.busy, |el| el.opacity(0.55))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.sync.busy {
                                    this.sync_push_now(cx);
                                }
                            })),
                        )
                        .when(!is_server, |el| {
                            el.child(
                                v3_btn(
                                    "sync-pull",
                                    if app.sync.pending_pull_confirm {
                                        "确认拉取"
                                    } else {
                                        "拉取"
                                    },
                                    None,
                                    if app.sync.pending_pull_confirm {
                                        BtnKind::Danger
                                    } else {
                                        BtnKind::Secondary
                                    },
                                    false,
                                    pal,
                                )
                                .when(app.sync.busy, |el| el.opacity(0.55))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if !this.sync.busy {
                                        this.sync_pull_now(cx);
                                    }
                                })),
                            )
                        })
                        .when(app.sync.pending_pull_confirm, |el| {
                            el.child(
                                v3_btn("sync-pull-cancel", "取消", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.sync.pending_pull_confirm = false;
                                        this.sync.status_msg = "就绪".into();
                                        cx.notify();
                                    })),
                            )
                        }),
                ),
        )
        .child(
            kv_row("定时自动同步", false, pal)
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .child(div().text_color(pal.text_1).child(if auto_mins == 0 {
                            "手动同步".into()
                        } else {
                            format!("每 {auto_mins} 分钟自动推送")
                        }))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child(if auto_mins == 0 {
                                    "设置间隔后将自动使用保险库口令定时同步"
                                } else {
                                    "后台静默加密推送，无需手动操作"
                                }),
                        ),
                )
                .child({
                    let int_opts = [
                        (0u64, "手动"),
                        (15, "15 分钟"),
                        (30, "30 分钟"),
                        (60, "60 分钟"),
                    ]
                    .into_iter()
                    .map(|(m, lbl)| DropdownItem::new(m, lbl, auto_mins == m))
                    .collect();
                    let cur_lbl = match auto_mins {
                        0 => "手动",
                        15 => "15 分钟",
                        30 => "30 分钟",
                        _ => "60 分钟",
                    };
                    ui::v3_select(
                        "sync-auto-int-dd",
                        cur_lbl,
                        int_opts,
                        pal,
                        cx,
                        |this, mins, _window, cx| {
                            this.config.sync.auto_sync_interval_mins = mins;
                            this.save_config();
                            cx.notify();
                        },
                    )
                }),
        )
        .child(
            kv_row_top("加密备份", false, pal).child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(6.0))
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input(&app.sync.backup_path_input, pal.bg_1, true)),
                            )
                            .child(
                                browse_icon_btn("sync-browse-bak", "选择已有备份文件用于恢复", pal)
                                    .on_click(cx.listener(|_this, _, window, cx| {
                                        ui::pick_file_for(
                                            "选择加密备份文件",
                                            window,
                                            cx,
                                            |this, path, window, cx| {
                                                let p = path.display().to_string();
                                                this.sync
                                                    .backup_path_input
                                                    .update(cx, |i, cx| i.set_value(p, window, cx));
                                                this.sync.pending_restore_confirm = false;
                                                cx.notify();
                                            },
                                        );
                                    })),
                            )
                            .child(
                                v3_btn(
                                    "sync-backup-export",
                                    "导出备份",
                                    Some(Icon::Download),
                                    BtnKind::Secondary,
                                    false,
                                    pal,
                                )
                                .tooltip(ui::tip("选择保存位置并导出端到端加密备份"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let cur = std::path::PathBuf::from(
                                        this.sync.backup_path_input.read(cx).value().trim(),
                                    );
                                    let dir = cur
                                        .parent()
                                        .filter(|p| p.is_dir())
                                        .map(|p| p.to_path_buf())
                                        .unwrap_or_else(|| this.paths.data_dir.clone());
                                    let suggested = cur
                                        .file_name()
                                        .map(|n| n.to_string_lossy().to_string())
                                        .unwrap_or_else(|| "atelier-backup.atb".into());
                                    ui::pick_save_file_for(
                                        dir,
                                        Some(suggested),
                                        window,
                                        cx,
                                        |this, path, window, cx| {
                                            let p = path.display().to_string();
                                            this.sync
                                                .backup_path_input
                                                .update(cx, |i, cx| i.set_value(p, window, cx));
                                            this.sync_export_backup(cx);
                                        },
                                    );
                                })),
                            )
                            .child(
                                v3_btn(
                                    "sync-backup-restore",
                                    if app.sync.pending_restore_confirm {
                                        "确认恢复"
                                    } else {
                                        "恢复"
                                    },
                                    None,
                                    if app.sync.pending_restore_confirm {
                                        BtnKind::Danger
                                    } else {
                                        BtnKind::Ghost
                                    },
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.sync_restore_backup(cx);
                                })),
                            )
                            .when(app.sync.pending_restore_confirm, |el| {
                                el.child(
                                    v3_btn(
                                        "sync-backup-cancel",
                                        "取消",
                                        None,
                                        BtnKind::Ghost,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.sync.pending_restore_confirm = false;
                                        this.sync.status_msg = "就绪".into();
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
                            .child(format!(
                                "共 {} 项本机配置，换电脑时用同步口令恢复",
                                syncable.len()
                            )),
                    ),
            ),
        );

    let status_is_err = app.sync.status_msg.contains("失败")
        || app.sync.status_msg.contains("请")
        || app.sync.status_msg.contains("拒绝")
        || app.sync.status_msg.contains("锁定");
    let status_note = (app.sync.status_msg != "就绪" && !app.sync.status_msg.is_empty()).then(|| {
        div()
            .flex_none()
            .mt(px(12.0))
            .text_size(px(12.0))
            .line_height(px(18.0))
            .text_color(if status_is_err { pal.danger } else { pal.text_2 })
            .child(app.sync.status_msg.clone())
    });

    let conflict_notice = app.sync.last_conflict_backup.as_ref().map(|path| {
        let path_str = path.display().to_string();
        let path_copy = path_str.clone();
        let meta_desc = match &app.sync.last_conflict_meta {
            Some((dev, ts, bytes)) => format!(
                "冲突副本来自 {dev}（{} · {} 字节）",
                ts.with_timezone(&Local).format("%m 月 %d 日 %H:%M"),
                format_thousands(*bytes)
            ),
            None => "发现远端冲突副本，已自动加密留存".into(),
        };
        v_flex()
            .flex_none()
            .mt(px(12.0))
            .p(px(12.0))
            .gap(px(8.0))
            .rounded(dim::RAD_ROW)
            .bg(pal.danger_tint)
            .border_1()
            .border_color(pal.danger.opacity(0.30))
            .child(
                h_flex()
                    .w_full()
                    .gap(px(10.0))
                    .items_center()
                    .child(icon_14(Icon::TriangleAlert, pal.danger))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .line_height(px(18.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.text_1)
                                    .child(meta_desc),
                            )
                            .child(
                                div()
                                    .font_family(mono_font_family())
                                    .text_size(px(11.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_3)
                                    .truncate()
                                    .child(path_str),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap(px(8.0))
                    .items_center()
                    .justify_end()
                    .child(
                        v3_btn(
                            "sync-conflict-restore",
                            if app.sync.pending_conflict_restore_confirm {
                                "确认恢复副本"
                            } else {
                                "恢复此副本"
                            },
                            None,
                            if app.sync.pending_conflict_restore_confirm {
                                BtnKind::Danger
                            } else {
                                BtnKind::Secondary
                            },
                            false,
                            pal,
                        )
                        .when(app.sync.busy, |el| el.opacity(0.55))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if !this.sync.busy {
                                this.sync_restore_conflict_backup(cx);
                            }
                        })),
                    )
                    .when(app.sync.pending_conflict_restore_confirm, |el| {
                        el.child(
                            v3_btn("sync-conflict-cancel", "取消", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.sync.pending_conflict_restore_confirm = false;
                                    this.sync.status_msg = "就绪".into();
                                    cx.notify();
                                })),
                        )
                    })
                    .child(
                        v3_btn("sync-conflict-copy", "复制路径", Some(Icon::Copy), BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(path_copy.clone()));
                                this.sync.status_msg = "已复制冲突副本文件路径".into();
                                cx.notify();
                            })),
                    )
                    .child(
                        v3_btn("sync-conflict-dismiss", "忽略", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.sync.last_conflict_backup = None;
                                this.sync.last_conflict_meta = None;
                                this.sync.pending_conflict_restore_confirm = false;
                                cx.notify();
                            })),
                    ),
            )
    });

    let server_cards = if is_server {
        render_server_management_cards(app, pal, cx)
    } else {
        None
    };

    v_flex()
        .w_full()
        .child(section_head(
            "同步与备份",
            "内容先在本机端到端加密再传输，中转网盘与服务端均看不到明文",
            pal,
        ))
        .child(main_card)
        .when_some(status_note, |el, s| el.child(s))
        .when_some(conflict_notice, |el, n| el.child(n))
        .when_some(server_cards, |el, card| el.child(card))
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use atelier_sync::restore_encrypted_backup;
    use std::time::Duration;

    #[::core::prelude::v1::test]
    fn sync_vault_scope_isolation_and_local_roundtrip() {
        let root = std::env::temp_dir().join(format!(
            "atelier-sync-ui-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let data_mac = root.join("mac");
        let data_win = root.join("win");
        let sync_dir = root.join("cloud");
        std::fs::create_dir_all(&data_mac).unwrap();
        std::fs::create_dir_all(&data_win).unwrap();

        std::fs::write(data_mac.join("config.json"), b"{}").unwrap();
        std::fs::write(data_mac.join("ssh_assets.toml"), b"hosts = []\n").unwrap();
        std::fs::write(data_mac.join("rdp_assets.toml"), b"hosts = []\n").unwrap();
        std::fs::create_dir_all(data_mac.join("knowledge")).unwrap();
        std::fs::write(data_mac.join("knowledge/spaces.toml"), b"spaces = []\n").unwrap();

        let files = SyncSnapshot::inspect_syncable_files(&data_mac);
        assert_eq!(files.len(), 4);

        let mut vm = VaultManager::new(root.join("vault.enc"), Duration::from_secs(300));
        vm.initialize_with_passphrase("vault-master-key").unwrap();
        let ssh_meta = vm
            .put_secret(
                None,
                "ssh-key",
                SecretScope::Ssh,
                SecretValue::new("ssh-secret"),
            )
            .unwrap();
        let vault = Arc::new(Mutex::new(vm));

        // Cross-scope secret must be rejected for Sync.
        assert!(fetch_sync_secret_from_vault(&vault, &ssh_meta.id).is_err());

        // Sync-scoped secret succeeds.
        let sync_id =
            store_sync_secret_in_vault(&vault, None, "sync-pass", "my-e2e-pass".into()).unwrap();
        let fetched = fetch_sync_secret_from_vault(&vault, &sync_id).unwrap();
        assert_eq!(fetched.as_str(), "my-e2e-pass");

        // Local push -> pull -> restore including desktop asset files.
        let snap = SyncSnapshot::collect_from_data_dir(&data_mac, "mac-m4").unwrap();
        let out = push_to_local_folder(&sync_dir, &snap, &fetched, None).unwrap();
        assert!(out.conflict_backup.is_none());

        let pulled = pull_from_local_folder(&sync_dir, &fetched).unwrap();
        let restored = pulled.apply_to_data_dir(&data_win).unwrap();
        assert_eq!(restored, 4);
        assert!(data_win.join("ssh_assets.toml").is_file());
        assert!(data_win.join("rdp_assets.toml").is_file());
        assert!(data_win.join("knowledge/spaces.toml").is_file());

        // Backup export & restore.
        let bak = root.join("dr.atelier-sync");
        assert!(export_encrypted_backup(&data_mac, &bak, "mac-m4", &fetched).unwrap() > 64);
        let dr_dir = root.join("dr_out");
        assert_eq!(restore_encrypted_backup(&bak, &dr_dir, &fetched).unwrap(), 4);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[::core::prelude::v1::test]
    fn server_sync_session_vault_roundtrip_and_zero_plaintext_config() {
        use crate::views::settings_sync_server::{
            load_server_session_from_vault, save_server_session_to_vault,
        };
        use atelier_sync::RemoteSyncSession;
        use atelier_sync_proto::{Key32, UserIdentityMaterial};
        use std::collections::BTreeMap;
        use uuid::Uuid;

        let root = std::env::temp_dir().join(format!(
            "atelier-srv-ui-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let mut vm = VaultManager::new(root.join("vault.enc"), Duration::from_secs(300));
        vm.initialize_with_passphrase("vault-master-key").unwrap();
        let vault = Arc::new(Mutex::new(vm));

        let mut cfg = HostConfig::default();
        assert!(!cfg.sync.is_server_bound());

        let identity = UserIdentityMaterial::generate();
        let scope_id = Uuid::new_v4();
        let mut session = RemoteSyncSession {
            server_url: "https://sync.atelier.local".into(),
            email: "ops@atelier.local".into(),
            user_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            personal_scope_id: scope_id,
            access_token: "eyJhbGciOiJIUzI1NiJ9.supersecret.sig".into(),
            refresh_token: "rt_super_secret_token_value".into(),
            identity,
            device_sign_secret: [0x11; 32],
            cached_scope_keys_b64: BTreeMap::new(),
        };
        session.put_scope_key(scope_id, 1, &Key32::from_bytes([0x5A; 32]));

        let sec_id = save_server_session_to_vault(&vault, None, &session).unwrap();
        cfg.sync.backend = SyncBackendTab::AtelierServer.as_str().into();
        cfg.sync.server_url = session.server_url.clone();
        cfg.sync.server_email = session.email.clone();
        cfg.sync.server_user_id = Some(session.user_id.to_string());
        cfg.sync.server_device_id = Some(session.device_id.to_string());
        cfg.sync.active_scope_id = Some(scope_id.to_string());
        cfg.sync.server_session_secret_id = Some(sec_id);
        assert!(cfg.sync.is_server_bound());
        assert_eq!(
            SyncBackendTab::from_config(&cfg.sync.backend),
            SyncBackendTab::AtelierServer
        );

        let cfg_path = root.join("config.json");
        cfg.save(&cfg_path).unwrap();
        let raw_cfg = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(
            !raw_cfg.contains("supersecret")
                && !raw_cfg.contains("rt_super_secret_token_value"),
            "config.json must never contain plaintext tokens or keys"
        );

        let loaded = load_server_session_from_vault(&vault, &cfg).unwrap();
        assert_eq!(loaded.user_id, session.user_id);
        assert_eq!(loaded.refresh_token, session.refresh_token);
        assert_eq!(loaded.personal_scope_id, scope_id);
        assert_eq!(
            loaded.get_scope_key(scope_id, 1).unwrap().as_bytes(),
            &[0x5A; 32]
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
