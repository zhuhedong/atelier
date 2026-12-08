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

use crate::app::{AtelierApp, ResizeTarget, SshCanvasShiftTab, SshCanvasTab};
use crate::icons::{Icon, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, mono_font_family};
use crate::ui::{
    self, BtnKind, DropdownItem, RowLeading, bare_textarea, browse_icon_btn, chip_btn, env_badge,
    icon_btn_tip, kbd, kbd_on_pri, pencil_label, prod_tick, seg_container, seg_item,
    sidebar_filter_box, sidebar_group, sidebar_project_filter_row, sidebar_row, sidebar_row2,
    status_dot, toggle_switch, toolbar, v3_btn, v3_input_sm, v3_textarea,
};
use atelier_ai::RemoteAiClient;
use atelier_host_core::{AppPaths, project_matches};
use atelier_protocol::{EnvironmentLevel, PermissionScope};
use atelier_vault::{SecretScope, SecretValue, VaultManager};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{InputEvent, InputState};
use gpui_component::menu::{ContextMenuExt, PopupMenuItem};
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::{h_flex, v_flex};
use std::cell::Cell;
use std::rc::Rc;
use mod_knowledge::index::sanitize_filename;
use mod_knowledge::model::KnowledgeKind;
use mod_ssh::{
    ActiveTunnelInfo, AuthMethod, BastionExpectEngine, BroadcastCoordinator, BroadcastTargetMeta,
    CpuSample, ExpectAction, ExpectContext, GatewayKind, GatewayProfile, HighlightColor,
    HighlightSet, HostAsset, HostKeyPolicy, LiveSshSession, LocalTerminalSession,
    RemoteEditHandle, SafetyCheckResult, SafetyGuard, ServerMetrics, SessionLogger, SftpEntry,
    SftpRemoteClient, SshAssetStore, SshAuthSecret, TermColor, TermSpan, TerminalDiagnoseRequest,
    TerminalDiagnoseResult, TerminalEmulator, TerminalSnapshot, TransferDirection, TransferQueue,
    TransferState, TunnelBroker, ZmodemSession, ZmodemState, ZmodemTrigger, apply_highlight_set,
    builtin_highlight_sets, cpu_usage_pct, diagnose_terminal_error, format_diagnose_as_runbook,
    looks_like_password_prompt, parse_df_root_pct, parse_portal_launch_uri, parse_proc_meminfo,
    parse_proc_net_dev, parse_proc_stat_line, parse_ssh_config, sanitize_terminal_excerpt,
    should_enable_monitor_probe, unique_non_clobbering_path,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, mpsc};
use zeroize::Zeroizing;

const MAX_SCROLLBACK_LINES: usize = 2000;
const DIAGNOSE_TAIL_LINES: usize = 40;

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

/// Pending TOFU host key fingerprint confirmation (first connect or changed host key).
#[derive(Debug, Clone)]
pub struct PendingTofuHostKey {
    pub session_id: String,
    pub host: HostAsset,
    pub host_port: String,
    pub observed_fingerprint: String,
    pub expected_fingerprint: Option<String>,
    pub is_mismatch: bool,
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
    Resize {
        cols: u16,
        rows: u16,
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
    SftpUploadLocalFile {
        task_id: String,
        local_path: PathBuf,
        remote_dest: String,
    },
    SftpMkdir(String),
    SftpRemoveFile(String),
    SftpRemoveDir(String),
    SftpRename {
        old_path: String,
        new_path: String,
    },
    SftpChmod {
        remote_path: String,
        mode: u32,
    },
    ZmodemStartReceive {
        download_dir: PathBuf,
    },
    ZmodemStartSend {
        local_path: PathBuf,
    },
    ZmodemCancel,
    OpenTunnel {
        remote_host: String,
        remote_port: u16,
    },
    CloseTunnel {
        tunnel_id: String,
    },
    Disconnect,
}

pub(crate) enum TerminalBackend {
    Local(LocalTerminalSession),
    Remote {
        emu: Arc<Mutex<TerminalEmulator>>,
        history_sink: Arc<Mutex<Vec<String>>>,
        alive: Arc<AtomicBool>,
        bytes_received: Arc<AtomicUsize>,
        cmd_tx: mpsc::UnboundedSender<RemoteSessionCommand>,
    },
}

pub struct TerminalTab {
    pub id: String,
    pub host_id: Option<String>,
    pub host_snapshot: Option<HostAsset>,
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
    pub zmodem_state: ZmodemState,
    pub zmodem_note: String,
    pub active_tunnels: Vec<ActiveTunnelInfo>,
    pub last_pty_size: (u16, u16),
    pub scroll_offset: usize,
    pub history_lines: Vec<String>,
    last_screen_lines: Vec<String>,
    last_synced_bytes: usize,
    last_known_alive: bool,
    pub(crate) backend: TerminalBackend,
}

impl TerminalTab {
    pub fn snapshot(&self) -> TerminalSnapshot {
        self.snapshot_with_history(0)
    }

    pub fn snapshot_with_history(&self, max_history: usize) -> TerminalSnapshot {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.snapshot_with_history(max_history),
            TerminalBackend::Remote { emu, .. } => emu
                .lock()
                .map(|e| e.snapshot_with_history(max_history))
                .unwrap_or(TerminalSnapshot {
                    cols: self.last_pty_size.0 as usize,
                    rows: self.last_pty_size.1 as usize,
                    cursor_row: 0,
                    cursor_col: 0,
                    title: self.title.clone(),
                    cwd_osc7: None,
                    lines: Vec::new(),
                    styled_lines: Vec::new(),
                    history_lines: 0,
                    last_zmodem: None,
                    app_cursor: false,
                    bracketed_paste: false,
                    show_cursor: true,
                    cursor_byte_start: None,
                    cursor_byte_end: None,
                    cursor_pad_spaces: 0,
                }),
        }
    }

    pub fn app_cursor_mode(&self) -> bool {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.app_cursor_mode(),
            TerminalBackend::Remote { emu, .. } => emu
                .lock()
                .map(|e| e.app_cursor_mode())
                .unwrap_or(false),
        }
    }

    pub fn bracketed_paste_mode(&self) -> bool {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.bracketed_paste_mode(),
            TerminalBackend::Remote { emu, .. } => emu
                .lock()
                .map(|e| e.bracketed_paste_mode())
                .unwrap_or(false),
        }
    }

    pub fn alt_screen_mode(&self) -> bool {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.alt_screen_mode(),
            TerminalBackend::Remote { emu, .. } => emu
                .lock()
                .map(|e| e.alt_screen_mode())
                .unwrap_or(false),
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

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let cols = cols.clamp(40, 240);
        let rows = rows.clamp(10, 80);
        if self.last_pty_size == (cols, rows) {
            return;
        }
        self.last_pty_size = (cols, rows);
        match &self.backend {
            TerminalBackend::Local(sess) => {
                let _ = sess.resize(cols, rows);
            }
            TerminalBackend::Remote { emu, cmd_tx, .. } => {
                if let Ok(mut g) = emu.lock() {
                    g.resize(cols as usize, rows as usize);
                }
                let _ = cmd_tx.send(RemoteSessionCommand::Resize { cols, rows });
            }
        }
    }

    pub fn send_raw(&self, text: &str, mask_log: bool) -> Result<(), String> {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.write_input(text).map_err(|e| e.to_string()),
            TerminalBackend::Remote { cmd_tx, .. } => cmd_tx
                .send(RemoteSessionCommand::SendInput {
                    data: text.to_string(),
                    mask_log,
                })
                .map_err(|_| "远端会话已断开".to_string()),
        }
    }

    pub fn cursor_line_text(&self) -> String {
        let snap = self.snapshot();
        snap.lines
            .get(snap.cursor_row)
            .cloned()
            .unwrap_or_default()
    }

    pub fn close(&self) {
        match &self.backend {
            TerminalBackend::Local(sess) => sess.kill(),
            TerminalBackend::Remote { cmd_tx, .. } => {
                let _ = cmd_tx.send(RemoteSessionCommand::Disconnect);
            }
        }
    }

    pub fn sync_scrollback(&mut self) {
        let cur_bytes = self.bytes_received();
        if cur_bytes == self.last_synced_bytes {
            return;
        }
        self.last_synced_bytes = cur_bytes;
        let prev_hist_len = self.history_lines.len();
        let snap = self.snapshot_with_history(MAX_SCROLLBACK_LINES);
        // Drain remote sink if used so it doesn't grow unbounded.
        if let TerminalBackend::Remote { history_sink, .. } = &self.backend
            && let Ok(mut g) = history_sink.lock()
        {
            g.clear();
        }
        let native_hist = snap.history_lines.min(snap.lines.len());
        self.history_lines = snap.lines[..native_hist].to_vec();
        self.last_screen_lines = snap.lines[native_hist..].to_vec();
        let added = self.history_lines.len().saturating_sub(prev_hist_len);
        if self.scroll_offset > 0 && added > 0 {
            self.scroll_offset = (self.scroll_offset + added).min(self.history_lines.len());
        } else {
            self.scroll_offset = self.scroll_offset.min(self.history_lines.len());
        }
    }

    pub fn all_lines_with_snapshot(&self) -> (TerminalSnapshot, Vec<String>) {
        let snap = self.snapshot_with_history(MAX_SCROLLBACK_LINES);
        let lines = snap.lines.clone();
        (snap, lines)
    }

    pub fn scroll_up(&mut self, lines: usize) {
        let max_off = self.history_lines.len();
        self.scroll_offset = (self.scroll_offset.saturating_add(lines)).min(max_off);
    }

    pub fn scroll_down(&mut self, lines: usize) {
        self.scroll_offset = self.scroll_offset.saturating_sub(lines);
    }

    pub fn scroll_to_bottom(&mut self) {
        self.scroll_offset = 0;
    }
}

pub enum SshAsyncEvent {
    SessionStatus {
        session_id: String,
        status: String,
        fingerprint: Option<String>,
        shell_ready: Option<bool>,
    },
    TofuChallenge {
        challenge: Box<PendingTofuHostKey>,
    },
    MfaPrompt {
        session_id: String,
        label: Option<String>,
    },
    MetricsUpdated {
        session_id: String,
        metrics: ServerMetrics,
    },
    ZmodemProgress {
        session_id: String,
        state: ZmodemState,
        note: String,
        saved_files: Vec<PathBuf>,
    },
    TunnelsUpdated {
        session_id: String,
        tunnels: Vec<ActiveTunnelInfo>,
        status: Option<String>,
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
    SftpOpFinished {
        session_id: String,
        message: String,
        is_error: bool,
        refresh_dir: Option<String>,
    },
    TransferUpdated {
        task_id: String,
        transferred: u64,
        state: TransferState,
        error: Option<String>,
    },
}

/// Native OS IME bridge for the SSH terminal canvas so macOS/Windows CJK input methods
/// compose right at the terminal cursor and commit directly into the active PTY.
pub struct SshImeBridge {
    pub app: WeakEntity<AtelierApp>,
    pub marked_text: String,
    pub cursor_bounds: Rc<Cell<Bounds<Pixels>>>,
}

impl SshImeBridge {
    pub fn new(app: WeakEntity<AtelierApp>, cursor_bounds: Rc<Cell<Bounds<Pixels>>>) -> Self {
        Self {
            app,
            marked_text: String::new(),
            cursor_bounds,
        }
    }

    pub fn has_marked_text(&self) -> bool {
        !self.marked_text.is_empty()
    }
}

impl EntityInputHandler for SshImeBridge {
    fn text_for_range(
        &mut self,
        _range_utf16: std::ops::Range<usize>,
        adjusted_range: &mut Option<std::ops::Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let len = self.marked_text.encode_utf16().count();
        *adjusted_range = Some(0..len);
        Some(self.marked_text.clone())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let len = self.marked_text.encode_utf16().count();
        Some(UTF16Selection {
            range: len..len,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<std::ops::Range<usize>> {
        if self.marked_text.is_empty() {
            None
        } else {
            Some(0..self.marked_text.encode_utf16().count())
        }
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.marked_text.is_empty() {
            self.marked_text.clear();
            let _ = self.app.update(cx, |_, cx| cx.notify());
        }
    }

    fn replace_text_in_range(
        &mut self,
        _range_utf16: Option<std::ops::Range<usize>>,
        new_text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.marked_text.clear();
        if !new_text.is_empty() {
            let committed = new_text.to_string();
            let _ = self.app.update(cx, |app, cx| {
                app.ssh.clear_term_selection();
                app.ssh.send_canvas_sequence(&committed);
                cx.notify();
            });
        } else {
            let _ = self.app.update(cx, |_, cx| cx.notify());
        }
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _range_utf16: Option<std::ops::Range<usize>>,
        new_text: &str,
        _new_selected_range_utf16: Option<std::ops::Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.marked_text = new_text.to_string();
        let _ = self.app.update(cx, |_, cx| cx.notify());
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: std::ops::Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let cb = self.cursor_bounds.get();
        if cb.size.height > px(0.0) {
            Some(cb)
        } else {
            Some(Bounds::new(
                point(bounds.origin.x + px(24.0), bounds.origin.y + px(36.0)),
                size(px(8.0), px(20.0)),
            ))
        }
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.marked_text.encode_utf16().count())
    }
}

pub struct SshViewState {
    pub assets_path: PathBuf,
    pub known_hosts_path: PathBuf,
    pub log_dir: PathBuf,
    pub store: SshAssetStore,
    pub selected_host_id: Option<String>,
    pub asset_filter_input: Entity<InputState>,
    pub canvas_focus: FocusHandle,
    pub preferred_pty_size: (u16, u16),

    // Quick add/edit-host form, gateway drawer, import preview, tools drawer, Portal URI bar & menus
    pub add_host_open: bool,
    pub editing_host_id: Option<String>,
    pub confirm_delete_host_id: Option<String>,
    pub host_form_error: Option<String>,
    pub portal_bar_open: bool,
    pub portal_error: Option<String>,
    pub more_menu_open: bool,
    pub pending_import_hosts: Option<Vec<HostAsset>>,
    pub gateway_drawer_id: Option<String>,
    pub gw_name_input: Entity<InputState>,
    pub gw_host_input: Entity<InputState>,
    pub gw_port_input: Entity<InputState>,
    pub gw_tpl_input: Entity<InputState>,
    pub gw_legacy_algos: bool,
    pub gw_disable_probe: bool,
    pub gw_form_error: Option<String>,
    pub confirm_delete_gw_id: Option<String>,
    pub tools_drawer_open: bool,
    pub tunnel_rhost_input: Entity<InputState>,
    pub tunnel_rport_input: Entity<InputState>,
    pub new_host_name_input: Entity<InputState>,
    pub new_host_group_input: Entity<InputState>,
    pub new_host_env: String,
    pub new_host_project_id: Option<String>,
    pub new_host_addr_input: Entity<InputState>,
    pub new_host_port_input: Entity<InputState>,
    pub new_host_user_input: Entity<InputState>,
    pub new_host_gateway_id: Option<String>,
    pub new_host_auth_method: AuthMethod,
    pub new_host_secret_id_input: Entity<InputState>,
    pub new_host_secret_value_input: Entity<InputState>,
    pub new_host_private_key_input: Entity<InputState>,
    pub new_host_ai_exclude: bool,
    pub portal_uri_input: Entity<InputState>,

    // Terminal sessions, mouse text selection, native IME, broadcast, search, TOFU & dual-pane compare
    pub tabs: Vec<TerminalTab>,
    pub active_tab_id: Option<String>,
    pub confirm_close_tab_id: Option<String>,
    pub pending_tofu: Option<PendingTofuHostKey>,
    pub dual_pane: bool,
    pub secondary_tab_idx: Option<usize>,
    pub term_sel_tab_id: Option<String>,
    pub term_sel_anchor: Option<(usize, usize)>,
    pub term_sel_cursor: Option<(usize, usize)>,
    pub term_sel_dragging: bool,
    pub term_canvas_origin: Rc<Cell<Point<Pixels>>>,
    pub term_cursor_bounds: Rc<Cell<Bounds<Pixels>>>,
    pub term_cell_w: Rc<Cell<f32>>,
    pub term_wheel_accum: f32,
    pub term_ime: Entity<SshImeBridge>,
    pub compose_collapsed: bool,
    pub search_open: bool,
    pub search_input: Entity<InputState>,
    pub search_match_idx: usize,
    pub search_has_stepped: bool,
    cached_search_key: Option<(String, usize, String)>,
    cached_search_matches: Vec<usize>,
    pub broadcast: BroadcastCoordinator,
    pub highlight_sets: Vec<HighlightSet>,
    pub safety_guard: SafetyGuard,
    pub pending_confirm: Option<PendingCommandConfirm>,
    pub compose_input: Entity<InputState>,
    pub compose_secret_mode: bool,
    pub compose_secret_input: Entity<InputState>,
    pub compose_force_confirm: bool,
    pub compose_history: Vec<String>,
    pub compose_history_idx: Option<usize>,
    pub compose_draft_source: Option<String>,
    pub compose_draft_warn: Option<String>,
    pub last_sent_info: Option<String>,
    pub mfa_input: Entity<InputState>,
    pub status_msg: String,

    // SFTP & Zmodem state (bound to `sftp_tab_id` so switching tabs never leaks operations)
    pub sftp_mode: SftpViewMode,
    pub sftp_tab_id: Option<String>,
    pub sftp_follow_osc7: bool,
    pub sftp_show_hidden: bool,
    pub local_sftp_dir: PathBuf,
    pub local_entries: Vec<LocalFsEntry>,
    pub remote_sftp_dir: String,
    pub remote_sftp_path_input: Entity<InputState>,
    pub sftp_upload_path_input: Entity<InputState>,
    pub sftp_mkdir_input: Entity<InputState>,
    pub sftp_pending_delete_path: Option<String>,
    pub sftp_pending_delete_is_dir: bool,
    pub sftp_rename_target: Option<String>,
    pub sftp_rename_input: Entity<InputState>,
    pub sftp_chmod_target: Option<String>,
    pub sftp_chmod_input: Entity<InputState>,
    pub remote_entries: Vec<SftpEntry>,
    pub sftp_selected_remote_path: Option<String>,
    pub sftp_busy: bool,
    pub sftp_status: String,
    pub sftp_status_is_error: bool,
    pub remote_edit_handle: Option<RemoteEditHandle>,
    pub remote_edit_input: Entity<InputState>,
    pub transfer_queue: TransferQueue,
    pub last_osc7_followed: Option<String>,
    pub zmodem_download_dir: PathBuf,
    pub zmodem_upload_input: Entity<InputState>,
    pub zmodem_session: ZmodemSession,
    pub zmodem_status: String,

    // AI Terminal Error Diagnosis drawer state (strictly bound to `diagnose_tab_id`)
    pub diagnose_drawer_open: bool,
    pub diagnose_tab_id: Option<String>,
    pub diagnose_ai_exclude: bool,
    pub diagnose_busy: bool,
    pub diagnose_preview: String,
    pub diagnose_result: Option<TerminalDiagnoseResult>,
    pub diagnose_status: String,
    diagnose_tx: std::sync::mpsc::Sender<(String, Result<TerminalDiagnoseResult, String>)>,
    diagnose_rx: std::sync::mpsc::Receiver<(String, Result<TerminalDiagnoseResult, String>)>,

    // Live PTY polling coordination (zero idle wakeups)
    pub last_local_bytes: usize,
    pub async_events: Arc<Mutex<Vec<SshAsyncEvent>>>,
    pub wake_notify: Arc<Notify>,
    pub boot_local_spawned: bool,
    _subscriptions: Vec<Subscription>,
}

impl SshViewState {
    pub fn new(
        paths: &AppPaths,
        wake_notify: Arc<Notify>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> Self {
        let assets_path = paths.data_dir.join("ssh_assets.toml");
        let known_hosts_path = paths.data_dir.join("ssh_known_hosts.json");
        let log_dir = paths.data_dir.join("ssh_logs");
        let store = SshAssetStore::load_or_starter(&assets_path)
            .unwrap_or_else(|_| SshAssetStore::starter_assets());
        let selected_host_id = store.hosts.first().map(|h| h.id.clone());
        let canvas_focus = cx.focus_handle();

        let local_sftp_dir = user_home_dir().unwrap_or_else(|| paths.data_dir.clone());
        let local_entries = read_local_dir(&local_sftp_dir, false);

        let asset_filter_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("筛选主机"));
        let portal_uri_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("粘贴 ssh:// 或 4A 登录链接，回车连接")
        });
        let new_host_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("主机名称，如 prod-api-03"));
        let new_host_group_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("dev/apps")
                .placeholder("分组名称")
        });
        let new_host_addr_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("主机地址或 IP"));
        let new_host_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("22")
                .placeholder("端口")
        });
        let new_host_user_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("ubuntu")
                .placeholder("用户名")
        });
        let new_host_secret_id_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("保险库凭据 ID（可选）")
        });
        let new_host_secret_value_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("直接输入登录密码存入保险库")
        });
        let new_host_private_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("粘贴 OpenSSH / PEM 私钥内容，或点击上方「从私钥文件导入」")
        });
        let gw_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("网关名称"));
        let gw_host_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("网关地址或域名"));
        let gw_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("2222")
                .placeholder("端口")
        });
        let gw_tpl_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("{{portal_user}}")
                .placeholder("账号模板，如 {{portal_user}}")
        });
        let tunnel_rhost_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("127.0.0.1")
                .placeholder("目标内网地址")
        });
        let tunnel_rport_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("5432")
                .placeholder("目标端口")
        });
        let compose_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("输入命令后发送；点击上方画布也可直接键盘交互")
        });
        let compose_secret_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("输入密码或口令后回车发送（不落盘、不记历史）")
        });
        let mfa_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("输入动态验证码后回车提交")
        });
        let remote_sftp_path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("/")
                .placeholder("远端路径，回车跳转")
        });
        let sftp_upload_path_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("本机文件路径，如 ~/app.conf，回车上传")
        });
        let sftp_mkdir_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("新建远端目录名，回车创建")
        });
        let sftp_rename_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入新名称后回车确认")
        });
        let sftp_chmod_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("八进制权限，如 644 / 755")
        });
        let remote_edit_input = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .placeholder("编辑远端配置文件")
        });
        let search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("搜索终端输出关键词，回车定位")
        });
        let zmodem_upload_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入待发送本机文件路径（如 ~/pkg.tar.gz），回车发送")
        });

        let sub_filter = cx.subscribe(&asset_filter_input, |_, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        let sub_search =
            cx.subscribe_in(&search_input, window, |this, input, event: &InputEvent, _window, cx| {
                match event {
                    InputEvent::Change => {
                        this.ssh.search_match_idx = 0;
                        this.ssh.search_has_stepped = false;
                        this.ssh.invalidate_search_cache();
                        cx.notify();
                    }
                    InputEvent::PressEnter { secondary } => {
                        let q = input.read(cx).value().to_string();
                        this.ssh.step_search_match(&q, !secondary);
                        cx.notify();
                    }
                    _ => {}
                }
            });
        let sub_compose =
            cx.subscribe_in(&compose_input, window, |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    // Always invalidate stale confirmation banners whenever command text changes!
                    this.ssh.pending_confirm = None;
                    if input.read(cx).value().trim().is_empty() {
                        this.ssh.compose_draft_source = None;
                        this.ssh.compose_draft_warn = None;
                        this.ssh.compose_force_confirm = false;
                    }
                    cx.notify();
                }
            });
        let sub_compose_secret = cx.subscribe_in(
            &compose_secret_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh.send_secret_compose(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_mfa = cx.subscribe_in(&mfa_input, window, |this, _, event: &InputEvent, window, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.ssh.submit_mfa_code(window, cx);
                cx.notify();
            }
        });
        let sub_portal =
            cx.subscribe_in(&portal_uri_input, window, |this, _, event: &InputEvent, window, cx| {
                match event {
                    InputEvent::Change => {
                        this.ssh.portal_error = None;
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        let vault = this.vault.clone();
                        let wake = this.wake_notify.clone();
                        if this.ssh.handle_portal_uri_launch(vault, wake, window, cx) {
                            this.ssh.close_portal_drawer(window, cx);
                        }
                        cx.notify();
                    }
                    _ => {}
                }
            });
        let sub_sftp_path = cx.subscribe_in(
            &remote_sftp_path_input,
            window,
            |this, input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    let dir = input.read(cx).value().trim().to_string();
                    let target = if dir.is_empty() { "/".into() } else { dir };
                    this.ssh.trigger_sftp_list(target);
                    cx.notify();
                }
            },
        );
        let sub_sftp_upload = cx.subscribe_in(
            &sftp_upload_path_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    let raw = input.read(cx).value().to_string();
                    if this.ssh.trigger_sftp_upload_local(raw) {
                        this.ssh
                            .sftp_upload_path_input
                            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    }
                    cx.notify();
                }
            },
        );
        let sub_sftp_mkdir = cx.subscribe_in(
            &sftp_mkdir_input,
            window,
            |this, input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    let raw = input.read(cx).value().to_string();
                    if this.ssh.trigger_sftp_mkdir(raw) {
                        this.ssh
                            .sftp_mkdir_input
                            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                    }
                    cx.notify();
                }
            },
        );
        let sub_sftp_rename = cx.subscribe_in(
            &sftp_rename_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh.confirm_sftp_rename(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_sftp_chmod = cx.subscribe_in(
            &sftp_chmod_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh.confirm_sftp_chmod(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_zmodem_up = cx.subscribe_in(
            &zmodem_upload_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh.zmodem_start_send(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_host_name = cx.subscribe_in(
            &new_host_name_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh_save_host_from_form(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_host_addr = cx.subscribe_in(
            &new_host_addr_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh_save_host_from_form(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_host_port = cx.subscribe_in(
            &new_host_port_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh_save_host_from_form(window, cx);
                    cx.notify();
                }
            },
        );
        let sub_host_user = cx.subscribe_in(
            &new_host_user_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.ssh_save_host_from_form(window, cx);
                    cx.notify();
                }
            },
        );

        let zmodem_download_dir = paths.data_dir.join("downloads");
        let zmodem_session = ZmodemSession::new_receiver(&zmodem_download_dir);
        let (diagnose_tx, diagnose_rx) = std::sync::mpsc::channel();
        let term_canvas_origin = Rc::new(Cell::new(point(px(0.0), px(0.0))));
        let term_cursor_bounds = Rc::new(Cell::new(Bounds::default()));
        let term_cell_w = Rc::new(Cell::new(8.0f32));
        let app_weak_ime = cx.entity().downgrade();
        let cursor_bounds_for_ime = term_cursor_bounds.clone();
        let term_ime = cx.new(move |_| SshImeBridge::new(app_weak_ime, cursor_bounds_for_ime));

        Self {
            assets_path,
            known_hosts_path,
            log_dir,
            store,
            selected_host_id,
            asset_filter_input,
            canvas_focus,
            preferred_pty_size: (104, 26),
            add_host_open: false,
            editing_host_id: None,
            confirm_delete_host_id: None,
            host_form_error: None,
            portal_bar_open: false,
            portal_error: None,
            more_menu_open: false,
            pending_import_hosts: None,
            gateway_drawer_id: None,
            gw_name_input,
            gw_host_input,
            gw_port_input,
            gw_tpl_input,
            gw_legacy_algos: true,
            gw_disable_probe: true,
            gw_form_error: None,
            confirm_delete_gw_id: None,
            tools_drawer_open: false,
            tunnel_rhost_input,
            tunnel_rport_input,
            new_host_name_input,
            new_host_group_input,
            new_host_env: "dev".into(),
            new_host_project_id: None,
            new_host_addr_input,
            new_host_port_input,
            new_host_user_input,
            new_host_gateway_id: None,
            new_host_auth_method: AuthMethod::VaultPassword,
            new_host_secret_id_input,
            new_host_secret_value_input,
            new_host_private_key_input,
            new_host_ai_exclude: false,
            portal_uri_input,
            tabs: Vec::new(),
            active_tab_id: None,
            confirm_close_tab_id: None,
            pending_tofu: None,
            dual_pane: false,
            secondary_tab_idx: None,
            term_sel_tab_id: None,
            term_sel_anchor: None,
            term_sel_cursor: None,
            term_sel_dragging: false,
            term_canvas_origin,
            term_cursor_bounds,
            term_cell_w,
            term_wheel_accum: 0.0,
            term_ime,
            compose_collapsed: false,
            search_open: false,
            search_input,
            search_match_idx: 0,
            search_has_stepped: false,
            cached_search_key: None,
            cached_search_matches: Vec::new(),
            broadcast: BroadcastCoordinator::default(),
            highlight_sets: builtin_highlight_sets(),
            safety_guard: SafetyGuard::default(),
            pending_confirm: None,
            compose_input,
            compose_secret_mode: false,
            compose_secret_input,
            compose_force_confirm: false,
            compose_history: Vec::new(),
            compose_history_idx: None,
            compose_draft_source: None,
            compose_draft_warn: None,
            last_sent_info: None,
            mfa_input,
            status_msg: "已就绪".into(),
            sftp_mode: SftpViewMode::Hidden,
            sftp_tab_id: None,
            sftp_follow_osc7: true,
            sftp_show_hidden: false,
            local_sftp_dir,
            local_entries,
            remote_sftp_dir: "/".into(),
            remote_sftp_path_input,
            sftp_upload_path_input,
            sftp_mkdir_input,
            sftp_pending_delete_path: None,
            sftp_pending_delete_is_dir: false,
            sftp_rename_target: None,
            sftp_rename_input,
            sftp_chmod_target: None,
            sftp_chmod_input,
            remote_entries: Vec::new(),
            sftp_selected_remote_path: None,
            sftp_busy: false,
            sftp_status: "连接远程主机后可浏览与编辑文件".into(),
            sftp_status_is_error: false,
            remote_edit_handle: None,
            remote_edit_input,
            transfer_queue: TransferQueue::default(),
            last_osc7_followed: None,
            zmodem_download_dir,
            zmodem_upload_input,
            zmodem_session,
            zmodem_status: String::new(),
            diagnose_drawer_open: false,
            diagnose_tab_id: None,
            diagnose_ai_exclude: false,
            diagnose_busy: false,
            diagnose_preview: String::new(),
            diagnose_result: None,
            diagnose_status: String::new(),
            diagnose_tx,
            diagnose_rx,
            last_local_bytes: 0,
            async_events: Arc::new(Mutex::new(Vec::new())),
            wake_notify,
            boot_local_spawned: false,
            _subscriptions: vec![
                sub_filter,
                sub_search,
                sub_compose,
                sub_compose_secret,
                sub_mfa,
                sub_portal,
                sub_sftp_path,
                sub_sftp_upload,
                sub_sftp_mkdir,
                sub_sftp_rename,
                sub_sftp_chmod,
                sub_zmodem_up,
                sub_host_name,
                sub_host_addr,
                sub_host_port,
                sub_host_user,
            ],
        }
    }

    pub fn invalidate_search_cache(&mut self) {
        self.cached_search_key = None;
        self.cached_search_matches.clear();
    }

    /// Computes dynamic PTY `(cols, rows)` from the live terminal viewport area and resizes tabs when needed.
    pub fn sync_viewport_pty_size(&mut self, avail_w: f32, avail_h: f32, font_size: u16) {
        let font_px = f32::from(font_size.clamp(11, 18));
        let pane_w = if self.dual_pane && self.tabs.len() >= 2 {
            (avail_w - 1.0) * 0.5
        } else {
            avail_w
        };
        let char_w = (font_px * 0.62).max(6.5);
        let line_h = (font_px * 1.68).round().max(18.0);
        let row_stride = line_h + 2.0;
        let cols = (((pane_w - 40.0).max(260.0)) / char_w).floor() as u16;
        let rows = (((avail_h - 32.0).max(180.0)) / row_stride).floor() as u16;
        let cols = cols.clamp(40, 240);
        let rows = rows.clamp(10, 80);
        self.preferred_pty_size = (cols, rows);
        for tab in &mut self.tabs {
            if tab.is_alive() {
                tab.resize(cols, rows);
            }
        }
    }

    pub fn close_all_drawers(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.more_menu_open = false;
        self.sftp_mode = SftpViewMode::Hidden;
        self.diagnose_drawer_open = false;
        self.tools_drawer_open = false;
        self.pending_import_hosts = None;
        self.gateway_drawer_id = None;
        self.gw_form_error = None;
        if self.add_host_open {
            self.close_host_drawer(window, cx);
        }
        if self.portal_bar_open {
            self.close_portal_drawer(window, cx);
        }
    }

    pub fn close_host_drawer(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.add_host_open = false;
        self.editing_host_id = None;
        self.confirm_delete_host_id = None;
        self.host_form_error = None;
        self.clear_sensitive_inputs(window, cx);
        window.focus(&self.canvas_focus);
    }

    pub fn close_portal_drawer(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.portal_bar_open = false;
        self.portal_error = None;
        self.portal_uri_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        window.focus(&self.canvas_focus);
    }

    /// Clears all in-memory sensitive SSH UI buffers (called on Vault lock, Cancel, and Esc).
    pub fn clear_sensitive_inputs(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.new_host_secret_value_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_private_key_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.portal_uri_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.compose_secret_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.mfa_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
    }

    pub fn clear_term_selection(&mut self) {
        self.term_sel_anchor = None;
        self.term_sel_cursor = None;
        self.term_sel_dragging = false;
    }

    /// Returns ordered `(start_row, start_col)..=(end_row, end_col)` if a non-empty selection
    /// belongs to `tab_id`.
    pub fn normalized_term_selection(&self, tab_id: &str) -> Option<((usize, usize), (usize, usize))> {
        if self.term_sel_tab_id.as_deref() != Some(tab_id) {
            return None;
        }
        let a = self.term_sel_anchor?;
        let b = self.term_sel_cursor?;
        if a == b {
            return None;
        }
        if a <= b { Some((a, b)) } else { Some((b, a)) }
    }

    /// Extracts the exact mouse-selected text across one or more terminal rows.
    pub fn extract_selected_terminal_text(&self, tab: &TerminalTab) -> Option<String> {
        let ((r0, c0), (r1, c1)) = self.normalized_term_selection(&tab.id)?;
        let max_hist = tab.history_lines.len().min(2000);
        let snap = tab.snapshot_with_history(max_hist);
        let mut out = String::new();
        for row in r0..=r1 {
            let Some(line) = snap.lines.get(row) else {
                continue;
            };
            if row > r0 {
                out.push('\n');
            }
            let start_c = if row == r0 { c0 } else { 0 };
            let end_c = if row == r1 { c1 } else { usize::MAX };
            let bs = visual_col_to_byte_idx(line, start_c);
            let be = if end_c == usize::MAX {
                line.trim_end().len()
            } else {
                visual_col_to_byte_idx(line, end_c)
            };
            if bs < be && be <= line.len() {
                out.push_str(&line[bs..be]);
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    pub fn copy_term_selection(&mut self, cx: &mut Context<AtelierApp>) -> bool {
        let selected = self
            .active_tab()
            .and_then(|t| self.extract_selected_terminal_text(t));
        if let Some(text) = selected {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
            self.status_msg = "已复制选中终端文本".into();
            return true;
        }
        false
    }

    pub fn delete_gateway_by_id(&mut self, gw_id: &str) {
        let name = self
            .store
            .gateways
            .iter()
            .find(|g| g.id == gw_id)
            .map(|g| g.name.clone())
            .unwrap_or_else(|| gw_id.to_string());
        self.store.gateways.retain(|g| g.id != gw_id);
        for h in &mut self.store.hosts {
            if h.gateway_id.as_deref() == Some(gw_id) {
                h.gateway_id = None;
            }
        }
        if self.new_host_gateway_id.as_deref() == Some(gw_id) {
            self.new_host_gateway_id = None;
        }
        self.gateway_drawer_id = None;
        self.confirm_delete_gw_id = None;
        self.gw_form_error = None;
        let _ = self.store.save(&self.assets_path);
        self.status_msg = format!("已删除堡垒机网关「{name}」");
    }

    /// Switches active terminal tab and cleanly isolates per-tab SFTP, AI Diagnose, Search, and Confirm states.
    pub fn select_tab(&mut self, tab_id: String) {
        if self.active_tab_id.as_deref() == Some(tab_id.as_str()) {
            return;
        }
        self.active_tab_id = Some(tab_id.clone());
        self.pending_confirm = None;
        self.confirm_close_tab_id = None;
        self.search_match_idx = 0;
        self.search_has_stepped = false;
        self.invalidate_search_cache();

        // Strictly isolate SFTP drawer state when switching tabs!
        if self.sftp_tab_id.as_deref() != Some(tab_id.as_str()) {
            self.sftp_tab_id = Some(tab_id.clone());
            self.remote_edit_handle = None;
            self.sftp_pending_delete_path = None;
            self.sftp_pending_delete_is_dir = false;
            self.sftp_rename_target = None;
            self.sftp_chmod_target = None;
            self.sftp_busy = false;
            self.sftp_status_is_error = false;
            self.remote_entries.clear();
            self.last_osc7_followed = None;
            if self.sftp_mode != SftpViewMode::Hidden {
                if self.active_tab().is_some_and(TerminalTab::is_remote) {
                    self.remote_sftp_dir = "/".into();
                    self.trigger_sftp_list("/".into());
                } else {
                    self.sftp_status = "当前为本机终端；切换到远程主机后可浏览远端文件".into();
                }
            }
        }

        // Strictly isolate AI Diagnose state when switching tabs so Host A logs NEVER leak to Host B!
        if self.diagnose_tab_id.as_deref() != Some(tab_id.as_str()) {
            self.diagnose_tab_id = None;
            self.diagnose_preview.clear();
            self.diagnose_result = None;
            self.diagnose_status.clear();
            self.diagnose_busy = false;
            if self.diagnose_drawer_open {
                self.refresh_diagnose_preview();
            }
        }
    }

    /// Returns whether the active tab (host-level OR global toggle) forbids sending logs to remote AI.
    pub fn effective_ai_exclude(&self) -> bool {
        if self.diagnose_ai_exclude {
            return true;
        }
        self.active_tab()
            .and_then(|t| t.host_id.as_deref())
            .and_then(|hid| self.store.hosts.iter().find(|h| h.id == hid))
            .is_some_and(|h| h.ai_exclude)
    }

    pub fn active_host_ai_exclude(&self) -> bool {
        self.active_tab()
            .and_then(|t| t.host_id.as_deref())
            .and_then(|hid| self.store.hosts.iter().find(|h| h.id == hid))
            .is_some_and(|h| h.ai_exclude)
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

    /// Fill the Compose Bar with a Runbook or Quick Command — NEVER auto-sends Enter!
    pub fn fill_compose_bar(
        &mut self,
        command: &str,
        source_title: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.fill_compose_bar_with_confirm(command, source_title, false, window, cx);
    }

    /// Fill the Compose Bar with optional forced two-step confirmation (e.g., Runbook `confirm=true`).
    pub fn fill_compose_bar_with_confirm(
        &mut self,
        command: &str,
        source_title: &str,
        force_confirm: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.pending_confirm = None;
        self.compose_secret_mode = false;
        self.compose_force_confirm = force_confirm;
        let clean = command.trim_end_matches(['\r', '\n']).to_string();
        let active_env = self
            .active_tab()
            .map(|t| t.env.as_str())
            .unwrap_or("dev");
        let warn = match self.safety_guard.check_command(&clean, active_env) {
            SafetyCheckResult::NeedsConfirmation { reason, .. } => Some(reason),
            SafetyCheckResult::Safe => {
                if force_confirm {
                    Some("该步骤标记为需二次确认，发送时会再次核对".into())
                } else if is_prod_env(active_env) {
                    Some("当前目标为生产环境，发送前请再次核对".into())
                } else {
                    None
                }
            }
        };
        self.compose_draft_source = Some(if source_title.starts_with("来自") {
            source_title.to_string()
        } else {
            format!("来自 {source_title}")
        });
        self.compose_draft_warn = warn;
        self.compose_input
            .update(cx, |i, cx| i.set_value(clean, window, cx));
        self.status_msg = format!("已填入草稿 · 来自 {source_title}");
    }

    pub fn spawn_local_terminal(&mut self) {
        let (cols, rows) = self.preferred_pty_size;
        let wake = self.wake_notify.clone();
        let on_output: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            wake.notify_waiters();
        });
        match LocalTerminalSession::spawn_default_with_wake(cols, rows, Some(on_output)) {
            Ok(sess) => {
                let id = sess.id.clone();
                let count = self
                    .tabs
                    .iter()
                    .filter(|t| matches!(t.backend, TerminalBackend::Local(_)))
                    .count()
                    + 1;
                let title = format!("本机终端 #{count}");
                // Broadcast safety: newly opened local shells NEVER auto-join an active broadcast!
                let muted = self.broadcast.is_enabled();
                self.broadcast.register_session(BroadcastTargetMeta {
                    session_id: id.clone(),
                    display_name: title.clone(),
                    env: "local".into(),
                    shell_ready: true,
                    muted,
                });
                self.tabs.push(TerminalTab {
                    id: id.clone(),
                    host_id: None,
                    host_snapshot: None,
                    title: title.clone(),
                    env: "local".into(),
                    is_4a_bastion: false,
                    shell_ready: true,
                    muted,
                    highlight_set_id: Some("linux-sys".into()),
                    monitor_policy: Err("本机终端暂不采集服务器指标".into()),
                    metrics: ServerMetrics::default(),
                    mfa_prompt: None,
                    status_text: "本机终端运行中".into(),
                    fingerprint: None,
                    log_path: None,
                    dismissed_zmodem: None,
                    zmodem_state: ZmodemState::Idle,
                    zmodem_note: String::new(),
                    active_tunnels: Vec::new(),
                    last_pty_size: (cols, rows),
                    scroll_offset: 0,
                    history_lines: Vec::new(),
                    last_screen_lines: Vec::new(),
                    last_synced_bytes: 0,
                    last_known_alive: true,
                    backend: TerminalBackend::Local(sess),
                });
                self.select_tab(id);
                self.status_msg = format!("已打开{title}");
            }
            Err(e) => {
                self.status_msg = format!("启动本机终端失败：{e}");
            }
        }
    }

    /// Requests closing a tab; live `prod` sessions require two-step confirmation first.
    pub fn request_close_tab(&mut self, tab_id: &str) {
        if let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id)
            && is_prod_env(&tab.env)
            && tab.is_alive()
        {
            if self.confirm_close_tab_id.as_deref() == Some(tab_id) {
                self.confirm_close_tab_id = None;
                self.close_tab(tab_id);
            } else {
                self.confirm_close_tab_id = Some(tab_id.to_string());
                self.status_msg = format!("「{}」是活跃生产会话，请再次确认关闭", tab.title);
            }
            return;
        }
        self.confirm_close_tab_id = None;
        self.close_tab(tab_id);
    }

    pub fn close_tab(&mut self, tab_id: &str) {
        self.pending_confirm = None;
        if self.confirm_close_tab_id.as_deref() == Some(tab_id) {
            self.confirm_close_tab_id = None;
        }
        if let Some(pos) = self.tabs.iter().position(|t| t.id == tab_id) {
            let tab = self.tabs.remove(pos);
            tab.close();
            self.broadcast.unregister_session(tab_id);
            if self.sftp_tab_id.as_deref() == Some(tab_id) {
                self.sftp_tab_id = None;
                self.remote_edit_handle = None;
                self.sftp_pending_delete_path = None;
                self.sftp_rename_target = None;
                self.sftp_chmod_target = None;
                self.sftp_busy = false;
                self.remote_entries.clear();
            }
            if self.diagnose_tab_id.as_deref() == Some(tab_id) {
                self.diagnose_tab_id = None;
                self.diagnose_preview.clear();
                self.diagnose_result = None;
                self.diagnose_busy = false;
            }
            if self.active_tab_id.as_deref() == Some(tab_id) {
                let next_id = self.tabs.first().map(|t| t.id.clone());
                self.active_tab_id = None;
                if let Some(nid) = next_id {
                    self.select_tab(nid);
                }
            }
            if self.tabs.len() < 2 {
                self.secondary_tab_idx = None;
            } else if let Some(sec) = self.secondary_tab_idx
                && sec >= self.tabs.len()
            {
                self.secondary_tab_idx = Some(self.tabs.len().saturating_sub(1));
            }
            self.status_msg = format!("已关闭会话：{}", tab.title);
        }
    }

    /// Reconnects a disconnected remote tab in place (closing the dead shell tab first).
    pub fn reconnect_tab(
        &mut self,
        tab_id: &str,
        vault: Arc<Mutex<VaultManager>>,
        wake: Arc<Notify>,
    ) {
        let host = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .and_then(|t| {
                t.host_id
                    .as_deref()
                    .and_then(|hid| self.store.hosts.iter().find(|h| h.id == hid).cloned())
                    .or_else(|| t.host_snapshot.clone())
            });
        let Some(host) = host else {
            self.status_msg = "未找到该会话对应的主机配置，无法重连".into();
            return;
        };
        self.close_tab(tab_id);
        self.connect_host_asset(&host, None, vault, wake);
    }

    /// Resolves the tab index shown in the right pane when dual-pane compare mode is active.
    pub fn resolved_secondary_tab_index(&self) -> Option<usize> {
        if !self.dual_pane || self.tabs.len() < 2 {
            return None;
        }
        let active_id = self.active_tab_id.as_deref();
        if let Some(idx) = self.secondary_tab_idx
            && let Some(t) = self.tabs.get(idx)
            && Some(t.id.as_str()) != active_id
        {
            return Some(idx);
        }
        self.tabs
            .iter()
            .position(|t| Some(t.id.as_str()) != active_id)
    }

    pub fn toggle_broadcast_mode(&mut self) {
        let next = !self.broadcast.is_enabled();
        self.pending_confirm = None;
        self.broadcast.set_enabled(next);
        if next {
            // Safety default: when enabling broadcast while remote tabs exist, mute local shells so
            // remote ops commands don't accidentally run on the developer's Mac/PC!
            let has_remote = self.tabs.iter().any(|t| t.is_remote() && t.is_alive());
            for tab in &mut self.tabs {
                if !tab.is_alive() {
                    self.broadcast.set_shell_ready(&tab.id, false);
                }
                if has_remote && !tab.is_remote() && !tab.muted {
                    tab.muted = true;
                    self.broadcast.set_muted(&tab.id, true);
                }
            }
            self.status_msg = if has_remote {
                "已开启多终端广播（本机终端已自动静默，可在顶部逐台切换）".into()
            } else {
                "已开启多终端广播".into()
            };
        } else {
            self.status_msg = "已停止广播".into();
        }
    }

    pub fn toggle_tab_muted(&mut self, tab_id: &str) {
        self.pending_confirm = None;
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.muted = !tab.muted;
            self.broadcast.set_muted(tab_id, tab.muted);
            self.status_msg = if tab.muted {
                format!("已将「{}」移出广播目标", tab.title)
            } else {
                format!("已将「{}」加入广播目标", tab.title)
            };
        }
    }

    /// Step 1 of two-step `~/.ssh/config` import: parses and opens a preview confirmation drawer.
    pub fn preview_import_ssh_config(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let Some(home) = user_home_dir() else {
            self.status_msg = "未找到用户主目录，无法读取 ~/.ssh/config".into();
            return;
        };
        let cfg_path = home.join(".ssh").join("config");
        if !cfg_path.exists() {
            self.status_msg = format!("未找到 {}", cfg_path.display());
            return;
        }
        match std::fs::read_to_string(&cfg_path) {
            Ok(content) => {
                let parsed = parse_ssh_config(&content);
                let fresh: Vec<HostAsset> = parsed
                    .into_iter()
                    .filter(|host| {
                        !self.store.hosts.iter().any(|h| {
                            h.id == host.id
                                || (h.name == host.name
                                    && h.hostname == host.hostname
                                    && h.port == host.port)
                        })
                    })
                    .collect();
                if fresh.is_empty() {
                    self.status_msg = "已读取 ~/.ssh/config，没有需要新增的主机".into();
                } else {
                    self.close_all_drawers(window, cx);
                    self.status_msg =
                        format!("从 ~/.ssh/config 识别到 {} 台新主机，请确认导入", fresh.len());
                    self.pending_import_hosts = Some(fresh);
                }
            }
            Err(e) => {
                self.status_msg = format!("读取 ~/.ssh/config 失败：{e}");
            }
        }
    }

    pub fn confirm_import_ssh_config(&mut self, window: &mut Window) {
        let Some(hosts) = self.pending_import_hosts.take() else {
            return;
        };
        let count = hosts.len();
        self.store.hosts.extend(hosts);
        let _ = self.store.save(&self.assets_path);
        self.status_msg = format!("已导入 {count} 台主机并保存到主机列表");
        window.focus(&self.canvas_focus);
    }

    /// Opens the Host Drawer in Add mode, resetting all fields cleanly and focusing the name input.
    pub fn open_add_host_drawer(
        &mut self,
        default_project_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.close_all_drawers(window, cx);
        self.editing_host_id = None;
        self.confirm_delete_host_id = None;
        self.host_form_error = None;
        self.new_host_env = "dev".into();
        self.new_host_project_id = default_project_id;
        self.new_host_gateway_id = None;
        self.new_host_auth_method = AuthMethod::VaultPassword;
        self.new_host_ai_exclude = false;
        self.new_host_name_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_group_input
            .update(cx, |i, cx| i.set_value("dev/apps".to_string(), window, cx));
        self.new_host_addr_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_port_input
            .update(cx, |i, cx| i.set_value("22".to_string(), window, cx));
        self.new_host_user_input
            .update(cx, |i, cx| i.set_value("ubuntu".to_string(), window, cx));
        self.new_host_secret_id_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_secret_value_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_private_key_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.add_host_open = true;
        self.new_host_name_input
            .update(cx, |i, cx| i.focus(window, cx));
    }

    /// Opens the Host Drawer in Edit mode populated with an existing host's properties.
    pub fn open_edit_host_drawer(
        &mut self,
        host_id: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(host) = self.store.hosts.iter().find(|h| h.id == host_id).cloned() else {
            return;
        };
        let auth_profile = host
            .auth_profile_id
            .as_deref()
            .and_then(|aid| self.store.find_auth(aid))
            .cloned();
        self.close_all_drawers(window, cx);
        self.editing_host_id = Some(host.id.clone());
        self.confirm_delete_host_id = None;
        self.host_form_error = None;
        self.new_host_env = host.env.clone();
        self.new_host_project_id = host.project_id.clone();
        self.new_host_gateway_id = host.gateway_id.clone();
        self.new_host_auth_method = auth_profile
            .as_ref()
            .map(|a| a.method)
            .unwrap_or(AuthMethod::VaultPassword);
        self.new_host_ai_exclude = host.ai_exclude;
        self.new_host_name_input
            .update(cx, |i, cx| i.set_value(host.name.clone(), window, cx));
        self.new_host_group_input
            .update(cx, |i, cx| i.set_value(host.group.clone(), window, cx));
        self.new_host_addr_input
            .update(cx, |i, cx| i.set_value(host.hostname.clone(), window, cx));
        self.new_host_port_input
            .update(cx, |i, cx| i.set_value(host.port.to_string(), window, cx));
        self.new_host_user_input
            .update(cx, |i, cx| i.set_value(host.username.clone(), window, cx));
        let sec_id = auth_profile
            .and_then(|a| a.secret_id)
            .unwrap_or_default();
        self.new_host_secret_id_input
            .update(cx, |i, cx| i.set_value(sec_id, window, cx));
        self.new_host_secret_value_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.new_host_private_key_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        self.add_host_open = true;
        self.new_host_name_input
            .update(cx, |i, cx| i.focus(window, cx));
    }

    pub fn open_gateway_drawer(
        &mut self,
        gw_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.close_all_drawers(window, cx);
        self.gw_form_error = None;
        if let Some(id) = gw_id
            && let Some(gw) = self.store.find_gateway(&id).cloned()
        {
            self.gateway_drawer_id = Some(gw.id);
            self.gw_legacy_algos = gw.legacy_algorithms;
            self.gw_disable_probe = gw.disable_monitor_probe;
            self.gw_name_input
                .update(cx, |i, cx| i.set_value(gw.name, window, cx));
            self.gw_host_input
                .update(cx, |i, cx| i.set_value(gw.hostname, window, cx));
            self.gw_port_input
                .update(cx, |i, cx| i.set_value(gw.port.to_string(), window, cx));
            self.gw_tpl_input
                .update(cx, |i, cx| i.set_value(gw.username_template, window, cx));
        } else {
            self.gateway_drawer_id = Some("__new__".into());
            self.gw_legacy_algos = true;
            self.gw_disable_probe = true;
            self.gw_name_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.gw_host_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            self.gw_port_input
                .update(cx, |i, cx| i.set_value("2222".to_string(), window, cx));
            self.gw_tpl_input
                .update(cx, |i, cx| i.set_value("{{portal_user}}".to_string(), window, cx));
        }
        self.gw_name_input.update(cx, |i, cx| i.focus(window, cx));
    }

    pub fn save_gateway_from_form(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let Some(target_id) = self.gateway_drawer_id.clone() else {
            return;
        };
        let name = self.gw_name_input.read(cx).value().trim().to_string();
        let hostname = self.gw_host_input.read(cx).value().trim().to_string();
        let port_raw = self.gw_port_input.read(cx).value().trim().to_string();
        let tpl = self.gw_tpl_input.read(cx).value().trim().to_string();
        if name.is_empty() || hostname.is_empty() {
            self.gw_form_error = Some("请填写网关名称与地址".into());
            return;
        }
        let Some(port) = port_raw.parse::<u16>().ok().filter(|&p| p > 0) else {
            self.gw_form_error = Some("端口必须为 1–65535 之间的整数".into());
            return;
        };
        let tpl = if tpl.is_empty() {
            "{{portal_user}}".to_string()
        } else {
            tpl
        };
        if target_id == "__new__" {
            let new_id = format!("gw_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
            self.store.gateways.push(GatewayProfile {
                id: new_id,
                name: name.clone(),
                kind: GatewayKind::Bastion4a,
                hostname,
                port,
                sftp_port: None,
                username_template: tpl,
                auth_profile_id: self.store.auth_profiles.first().map(|a| a.id.clone()),
                legacy_algorithms: self.gw_legacy_algos,
                disable_monitor_probe: self.gw_disable_probe,
                expect_steps: Vec::new(),
            });
            self.status_msg = format!("已添加网关「{name}」");
        } else if let Some(gw) = self.store.gateways.iter_mut().find(|g| g.id == target_id) {
            gw.name = name.clone();
            gw.hostname = hostname;
            gw.port = port;
            gw.username_template = tpl;
            gw.legacy_algorithms = self.gw_legacy_algos;
            gw.disable_monitor_probe = self.gw_disable_probe;
            self.status_msg = format!("已更新网关「{name}」");
        }
        let _ = self.store.save(&self.assets_path);
        self.gateway_drawer_id = None;
        self.gw_form_error = None;
        window.focus(&self.canvas_focus);
    }

    pub fn open_portal_drawer(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.close_all_drawers(window, cx);
        self.portal_error = None;
        self.portal_bar_open = true;
        self.portal_uri_input
            .update(cx, |i, cx| i.focus(window, cx));
    }

    /// Parses Portal URI and initiates connection. Returns `true` on success so caller closes the drawer;
    /// returns `false` on error and keeps the drawer open with an inline error (never leaking credentials).
    pub fn handle_portal_uri_launch(
        &mut self,
        vault: Arc<Mutex<VaultManager>>,
        wake: Arc<Notify>,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> bool {
        let raw = self.portal_uri_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            self.portal_error = Some("请先粘贴 ssh://、ugate:// 或 xshell:// 登录链接".into());
            return false;
        }
        match parse_portal_launch_uri(&raw) {
            Ok(target) => {
                self.portal_error = None;
                let host_id = format!(
                    "portal_{}_{}",
                    target.hostname.replace(['.', ':'], "_"),
                    target.port
                );
                let env = if target.hostname.contains("prod") || target.scheme == "ugate" {
                    "prod".into()
                } else {
                    "dev".into()
                };
                let host = HostAsset {
                    id: host_id.clone(),
                    name: format!(
                        "{} ({}:{})",
                        target.scheme.to_uppercase(),
                        target.hostname,
                        target.port
                    ),
                    group: "portal/ephemeral".into(),
                    env,
                    project_id: None,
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
                    ai_exclude: target.hostname.contains("prod") || target.scheme == "ugate",
                    proxy_jump: None,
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
                true
            }
            Err(e) => {
                self.portal_error = Some(e.to_string());
                self.status_msg = format!("登录链接解析失败：{e}");
                false
            }
        }
    }

    pub fn delete_host_by_id(&mut self, host_id: &str, window: &mut Window, cx: &mut Context<AtelierApp>) {
        if let Some(pos) = self.store.hosts.iter().position(|h| h.id == host_id) {
            let removed = self.store.hosts.remove(pos);
            let _ = self.store.save(&self.assets_path);
            if self.selected_host_id.as_deref() == Some(host_id) {
                self.selected_host_id = self.store.hosts.first().map(|h| h.id.clone());
            }
            self.status_msg = format!("已删除主机「{}」", removed.name);
        }
        self.close_host_drawer(window, cx);
    }

    pub fn connect_host_by_id(
        &mut self,
        host_id: &str,
        vault: Arc<Mutex<VaultManager>>,
        wake: Arc<Notify>,
    ) {
        let Some(host) = self.store.hosts.iter().find(|h| h.id == host_id).cloned() else {
            self.status_msg = format!("未找到主机：{host_id}");
            return;
        };
        self.selected_host_id = Some(host.id.clone());
        self.connect_host_asset(&host, None, vault, wake);
    }

    pub fn trust_pending_tofu_and_reconnect(
        &mut self,
        vault: Arc<Mutex<VaultManager>>,
        wake: Arc<Notify>,
    ) {
        let Some(challenge) = self.pending_tofu.take() else {
            return;
        };
        save_known_host_fp(
            &self.known_hosts_path,
            &challenge.host_port,
            &challenge.observed_fingerprint,
        );
        self.close_tab(&challenge.session_id);
        self.status_msg = format!("已信任主机指纹 {}，正在重新连接...", challenge.host_port);
        self.connect_host_asset(&challenge.host, None, vault, wake);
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
        // Refuse silent ProxyJump bypass right away before spawning a dead tab.
        if gateway.is_none()
            && let Some(pj) = host.proxy_jump.as_deref().filter(|s| !s.trim().is_empty())
        {
            self.status_msg = format!(
                "「{}」配置了跳板机（{pj}），请先编辑主机关联网关后再连接",
                host.name
            );
            return;
        }
        let is_4a = gateway
            .as_ref()
            .is_some_and(|g| g.kind == GatewayKind::Bastion4a);
        let monitor_policy = should_enable_monitor_probe(host, gateway.as_ref());

        // Resolve SSH auth strictly via Vault (SecretScope::Ssh), SSH Agent, KeyboardInteractive, or local key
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

        let (init_cols, init_rows) = self.preferred_pty_size;
        let session_id = uuid::Uuid::new_v4().to_string();
        let emu = Arc::new(Mutex::new(TerminalEmulator::new(
            init_cols as usize,
            init_rows as usize,
        )));
        let history_sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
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

        // Broadcast safety: newly opened prod tabs or tabs opened while broadcast is active start muted!
        let muted = self.broadcast.is_enabled() && is_prod_env(&host.env);
        self.broadcast.register_session(BroadcastTargetMeta {
            session_id: session_id.clone(),
            display_name: host.name.clone(),
            env: host.env.clone(),
            shell_ready: initial_shell_ready,
            muted,
        });

        self.tabs.push(TerminalTab {
            id: session_id.clone(),
            host_id: Some(host.id.clone()),
            host_snapshot: Some(host.clone()),
            title: host.name.clone(),
            env: host.env.clone(),
            is_4a_bastion: is_4a,
            shell_ready: initial_shell_ready,
            muted,
            highlight_set_id: host
                .highlight_set
                .clone()
                .or_else(|| Some("linux-sys".into())),
            monitor_policy: monitor_policy.clone(),
            metrics: init_metrics,
            mfa_prompt: None,
            status_text: if is_4a {
                "正在连接 4A 堡垒机...".into()
            } else {
                format!("正在连接 {}@{}:{}...", host.username, host.hostname, host.port)
            },
            fingerprint: None,
            log_path,
            dismissed_zmodem: None,
            zmodem_state: ZmodemState::Idle,
            zmodem_note: String::new(),
            active_tunnels: Vec::new(),
            last_pty_size: (init_cols, init_rows),
            scroll_offset: 0,
            history_lines: Vec::new(),
            last_screen_lines: Vec::new(),
            last_synced_bytes: 0,
            last_known_alive: true,
            backend: TerminalBackend::Remote {
                emu: emu.clone(),
                history_sink: history_sink.clone(),
                alive: alive.clone(),
                bytes_received: bytes_received.clone(),
                cmd_tx,
            },
        });
        self.select_tab(session_id.clone());
        self.status_msg = format!("正在连接 {}", host.name);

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

                    {
                        let via_note = if is_4a { "（经 4A 网关）" } else { "" };
                        let banner = format!(
                            "\x1b[36m[Atelier]\x1b[0m 正在连接 {target_key}{via_note}...\r\n"
                        );
                        if let Some(logger) = &log_result {
                            let _ = logger.append_output(&banner);
                        }
                        if let Ok(mut g) = emu.lock() {
                            g.feed_bytes(banner.as_bytes());
                            bytes_received.fetch_add(banner.len(), Ordering::Relaxed);
                        }
                    }
                    wake.notify_waiters();

                    let session = match LiveSshSession::connect_host_with_policy(
                        &host_clone,
                        gateway_clone.as_ref(),
                        auth_secret,
                        expected_fp.clone(),
                        HostKeyPolicy::RequireKnownOrConfirm,
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            let err_str = format!("{e:#}");
                            // Parse structured TOFU host key challenge (unknown or mismatch)
                            if let Some(challenge) = parse_tofu_error(&sid, &host_clone, &err_str) {
                                let banner = if challenge.is_mismatch {
                                    format!(
                                        "\r\n\x1b[31m[安全警告]\x1b[0m 主机 {} 的密钥指纹已变更！\r\n原指纹：{}\r\n新指纹：{}\r\n",
                                        challenge.host_port,
                                        challenge.expected_fingerprint.as_deref().unwrap_or("-"),
                                        challenge.observed_fingerprint
                                    )
                                } else {
                                    format!(
                                        "\r\n\x1b[33m[首次连接确认]\x1b[0m 主机 {} 指纹：{}\r\n请在上方横幅确认信任后继续连接。\r\n",
                                        challenge.host_port, challenge.observed_fingerprint
                                    )
                                };
                                if let Some(logger) = &log_result {
                                    let _ = logger.append_output(&banner);
                                }
                                if let Ok(mut g) = emu.lock() {
                                    g.feed_bytes(banner.as_bytes());
                                }
                                bytes_received.fetch_add(banner.len(), Ordering::Relaxed);
                                alive.store(false, Ordering::Relaxed);
                                push_event(
                                    &events,
                                    SshAsyncEvent::TofuChallenge {
                                        challenge: Box::new(challenge),
                                    },
                                    &wake,
                                );
                                return;
                            }
                            let err_line = format!("\r\n\x1b[31m[连接失败]\x1b[0m {err_str}\r\n");
                            if let Some(logger) = &log_result {
                                let _ = logger.append_output(&err_line);
                            }
                            if let Ok(mut g) = emu.lock() {
                                g.feed_bytes(err_line.as_bytes());
                            }
                            bytes_received.fetch_add(err_line.len(), Ordering::Relaxed);
                            alive.store(false, Ordering::Relaxed);
                            push_event(
                                &events,
                                SshAsyncEvent::SessionStatus {
                                    session_id: sid.clone(),
                                    status: format!("连接失败：{err_str}"),
                                    fingerprint: None,
                                    shell_ready: Some(false),
                                },
                                &wake,
                            );
                            return;
                        }
                    };

                    let handle = session.handle();
                    let mut channel = match handle.channel_open_session().await {
                        Ok(ch) => ch,
                        Err(e) => {
                            let err_str = format!("{e:#}");
                            let err_line =
                                format!("\r\n\x1b[31m[连接失败]\x1b[0m 打开终端通道失败：{err_str}\r\n");
                            if let Some(logger) = &log_result {
                                let _ = logger.append_output(&err_line);
                            }
                            if let Ok(mut g) = emu.lock() {
                                g.feed_bytes(err_line.as_bytes());
                            }
                            bytes_received.fetch_add(err_line.len(), Ordering::Relaxed);
                            alive.store(false, Ordering::Relaxed);
                            push_event(
                                &events,
                                SshAsyncEvent::SessionStatus {
                                    session_id: sid.clone(),
                                    status: format!("打开终端通道失败：{err_str}"),
                                    fingerprint: session.observed_fingerprint.clone(),
                                    shell_ready: Some(false),
                                },
                                &wake,
                            );
                            return;
                        }
                    };

                    let _ = channel
                        .request_pty(
                            false,
                            "xterm-256color",
                            init_cols as u32,
                            init_rows as u32,
                            0,
                            0,
                            &[],
                        )
                        .await;
                    if let Err(e) = channel.request_shell(true).await {
                        let err_str = format!("{e:#}");
                        let err_line =
                            format!("\r\n\x1b[31m[连接失败]\x1b[0m 启动交互终端失败：{err_str}\r\n");
                        if let Some(logger) = &log_result {
                            let _ = logger.append_output(&err_line);
                        }
                        if let Ok(mut g) = emu.lock() {
                            g.feed_bytes(err_line.as_bytes());
                        }
                        bytes_received.fetch_add(err_line.len(), Ordering::Relaxed);
                        alive.store(false, Ordering::Relaxed);
                        push_event(
                            &events,
                            SshAsyncEvent::SessionStatus {
                                session_id: sid.clone(),
                                status: format!("启动交互终端失败：{err_str}"),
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
                                format!("已连接 {} · 正在自动登录堡垒机...", session.host_port)
                            },
                            fingerprint: session.observed_fingerprint.clone(),
                            shell_ready: Some(ready_now),
                        },
                        &wake,
                    );

                    let mut sftp_client: Option<SftpRemoteClient> = None;
                    let mut prev_cpu: Option<CpuSample> = None;
                    let mut utf8_pending: Vec<u8> = Vec::new();
                    let mut active_zmodem: Option<ActiveZmodem> = None;
                    let tunnel_broker = Arc::new(TunnelBroker::default());

                    loop {
                        tokio::select! {
                            msg = channel.wait() => {
                                match msg {
                                    Some(russh::ChannelMsg::Data { data })
                                    | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                                        let slice: &[u8] = &data;

                                        // When ZMODEM is actively armed, handle wire frames directly!
                                        if let Some(zm) = active_zmodem.as_mut() {
                                            let step_res = match zm {
                                                ActiveZmodem::Receive(sess) => sess.feed_receive_stream(slice),
                                                ActiveZmodem::Send(sess) => sess.feed_send_stream(slice),
                                            };
                                            match step_res {
                                                Ok(step) => {
                                                    if !step.reply_bytes.is_empty() {
                                                        let _ = channel.data(&step.reply_bytes[..]).await;
                                                    }
                                                    let cur_state = match zm {
                                                        ActiveZmodem::Receive(s) | ActiveZmodem::Send(s) => s.state(),
                                                    };
                                                    let note = step.status_note.unwrap_or_else(|| {
                                                        if let Some(fname) = &step.active_filename {
                                                            format!(
                                                                "{fname} · 已传输 {}",
                                                                format_bytes_human(step.bytes_transferred)
                                                            )
                                                        } else {
                                                            zmodem_state_label(cur_state).to_string()
                                                        }
                                                    });
                                                    let done = step.completed || step.aborted;
                                                    push_event(
                                                        &events,
                                                        SshAsyncEvent::ZmodemProgress {
                                                            session_id: sid.clone(),
                                                            state: cur_state,
                                                            note,
                                                            saved_files: step.saved_files,
                                                        },
                                                        &wake,
                                                    );
                                                    if done {
                                                        active_zmodem = None;
                                                    }
                                                }
                                                Err(err) => {
                                                    let abort = match zm {
                                                        ActiveZmodem::Receive(s) | ActiveZmodem::Send(s) => s.abort(),
                                                    };
                                                    let _ = channel.data(&abort[..]).await;
                                                    active_zmodem = None;
                                                    push_event(
                                                        &events,
                                                        SshAsyncEvent::ZmodemProgress {
                                                            session_id: sid.clone(),
                                                            state: ZmodemState::Aborted,
                                                            note: format!("ZMODEM 传输异常：{err}"),
                                                            saved_files: Vec::new(),
                                                        },
                                                        &wake,
                                                    );
                                                }
                                            }
                                            continue;
                                        }

                                        let pty_replies = if let Ok(mut g) = emu.lock() {
                                            g.feed_bytes(slice);
                                            g.drain_pty_writes()
                                        } else {
                                            Vec::new()
                                        };
                                        for reply in pty_replies {
                                            let _ = channel.data(reply.as_bytes()).await;
                                        }
                                        bytes_received.fetch_add(slice.len(), Ordering::Relaxed);
                                        // Reassemble multi-byte UTF-8 characters split across TCP frames!
                                        let text = decode_utf8_stream(&mut utf8_pending, slice);
                                        if !text.is_empty() {
                                            if let Some(logger) = &log_result {
                                                let _ = logger.append_output(&text);
                                            }
                                            if let Some(engine) = expect_engine.as_mut()
                                                && !engine.is_shell_ready()
                                            {
                                                match engine.feed(&text, &expect_ctx) {
                                                    Ok(ExpectAction::Send { payload, mask_log, shell_ready_after }) => {
                                                        let _ = channel.data(payload.as_bytes()).await;
                                                        if let Some(logger) = &log_result {
                                                            let _ = logger.append_input(&payload, mask_log);
                                                        }
                                                        if shell_ready_after {
                                                            push_event(
                                                                &events,
                                                                SshAsyncEvent::SessionStatus {
                                                                    session_id: sid.clone(),
                                                                    status: format!("4A 认证已完成（{}）", host_clone.hostname),
                                                                    fingerprint: session.observed_fingerprint.clone(),
                                                                    shell_ready: Some(true),
                                                                },
                                                                &wake,
                                                            );
                                                        }
                                                    }
                                                    Ok(ExpectAction::RequestMfaPrompt { label }) => {
                                                        push_event(
                                                            &events,
                                                            SshAsyncEvent::MfaPrompt {
                                                                session_id: sid.clone(),
                                                                label: Some(label),
                                                            },
                                                            &wake,
                                                        );
                                                    }
                                                    Ok(ExpectAction::ShellReady) => {
                                                        push_event(
                                                            &events,
                                                            SshAsyncEvent::SessionStatus {
                                                                session_id: sid.clone(),
                                                                status: format!("4A 认证已完成（{}）", host_clone.hostname),
                                                                fingerprint: session.observed_fingerprint.clone(),
                                                                shell_ready: Some(true),
                                                            },
                                                            &wake,
                                                        );
                                                    }
                                                    Ok(ExpectAction::WaitMore) => {}
                                                    Err(err) => {
                                                        push_event(
                                                            &events,
                                                            SshAsyncEvent::SessionStatus {
                                                                session_id: sid.clone(),
                                                                status: format!("堡垒机自动认证中止：{err}"),
                                                                fingerprint: session.observed_fingerprint.clone(),
                                                                shell_ready: Some(false),
                                                            },
                                                            &wake,
                                                        );
                                                    }
                                                }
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
                                    Some(RemoteSessionCommand::Resize { cols, rows }) => {
                                        let _ = channel
                                            .window_change(cols as u32, rows as u32, 0, 0)
                                            .await;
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
                                                        status: format!("4A 验证通过（{}）", host_clone.hostname),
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
                                        // Run heavy streaming download on a dedicated SFTP channel task so
                                        // interactive terminal `channel.wait()` is NEVER blocked!
                                        let h_dl = handle.clone();
                                        let ev_dl = events.clone();
                                        let wk_dl = wake.clone();
                                        let sid_dl = sid.clone();
                                        tokio::spawn(async move {
                                            push_event(
                                                &ev_dl,
                                                SshAsyncEvent::TransferUpdated {
                                                    task_id: task_id.clone(),
                                                    transferred: 0,
                                                    state: TransferState::Running,
                                                    error: None,
                                                },
                                                &wk_dl,
                                            );
                                            let outcome = match open_dedicated_sftp(&h_dl).await {
                                                Ok(client) => {
                                                    let mut last_reported: u64 = 0;
                                                    client
                                                        .download_to_file(&remote_path, &local_dest, |done, _total| {
                                                            if done.saturating_sub(last_reported) >= 256 * 1024 {
                                                                last_reported = done;
                                                                push_event(
                                                                    &ev_dl,
                                                                    SshAsyncEvent::TransferUpdated {
                                                                        task_id: task_id.clone(),
                                                                        transferred: done,
                                                                        state: TransferState::Running,
                                                                        error: None,
                                                                    },
                                                                    &wk_dl,
                                                                );
                                                            }
                                                        })
                                                        .await
                                                        .map_err(|e| e.to_string())
                                                }
                                                Err(e) => Err(e),
                                            };
                                            match outcome {
                                                Ok(bytes) => {
                                                    let saved_name = local_dest
                                                        .file_name()
                                                        .and_then(|n| n.to_str())
                                                        .unwrap_or(&remote_path);
                                                    push_event(
                                                        &ev_dl,
                                                        SshAsyncEvent::TransferUpdated {
                                                            task_id,
                                                            transferred: bytes,
                                                            state: TransferState::Completed,
                                                            error: None,
                                                        },
                                                        &wk_dl,
                                                    );
                                                    push_event(
                                                        &ev_dl,
                                                        SshAsyncEvent::SftpOpFinished {
                                                            session_id: sid_dl,
                                                            message: format!(
                                                                "已下载到 {saved_name}（{}）",
                                                                format_bytes_human(bytes)
                                                            ),
                                                            is_error: false,
                                                            refresh_dir: None,
                                                        },
                                                        &wk_dl,
                                                    );
                                                }
                                                Err(err) => {
                                                    push_event(
                                                        &ev_dl,
                                                        SshAsyncEvent::TransferUpdated {
                                                            task_id,
                                                            transferred: 0,
                                                            state: TransferState::Failed,
                                                            error: Some(err.clone()),
                                                        },
                                                        &wk_dl,
                                                    );
                                                    push_event(
                                                        &ev_dl,
                                                        SshAsyncEvent::SftpOpFinished {
                                                            session_id: sid_dl,
                                                            message: format!("下载失败：{err}"),
                                                            is_error: true,
                                                            refresh_dir: None,
                                                        },
                                                        &wk_dl,
                                                    );
                                                }
                                            }
                                        });
                                    }
                                    Some(RemoteSessionCommand::SftpUploadLocalFile { task_id, local_path, remote_dest }) => {
                                        // Concurrent 64 KiB streaming upload on dedicated SFTP channel.
                                        let h_up = handle.clone();
                                        let ev_up = events.clone();
                                        let wk_up = wake.clone();
                                        let sid_up = sid.clone();
                                        tokio::spawn(async move {
                                            push_event(
                                                &ev_up,
                                                SshAsyncEvent::TransferUpdated {
                                                    task_id: task_id.clone(),
                                                    transferred: 0,
                                                    state: TransferState::Running,
                                                    error: None,
                                                },
                                                &wk_up,
                                            );
                                            let outcome = match open_dedicated_sftp(&h_up).await {
                                                Ok(client) => {
                                                    let mut last_reported: u64 = 0;
                                                    client
                                                        .upload_from_file(&local_path, &remote_dest, |done, _total| {
                                                            if done.saturating_sub(last_reported) >= 256 * 1024 {
                                                                last_reported = done;
                                                                push_event(
                                                                    &ev_up,
                                                                    SshAsyncEvent::TransferUpdated {
                                                                        task_id: task_id.clone(),
                                                                        transferred: done,
                                                                        state: TransferState::Running,
                                                                        error: None,
                                                                    },
                                                                    &wk_up,
                                                                );
                                                            }
                                                        })
                                                        .await
                                                        .map_err(|e| e.to_string())
                                                }
                                                Err(e) => Err(e),
                                            };
                                            match outcome {
                                                Ok(bytes) => {
                                                    let refresh_dir = Some(parent_remote_path(&remote_dest));
                                                    push_event(
                                                        &ev_up,
                                                        SshAsyncEvent::TransferUpdated {
                                                            task_id,
                                                            transferred: bytes,
                                                            state: TransferState::Completed,
                                                            error: None,
                                                        },
                                                        &wk_up,
                                                    );
                                                    push_event(
                                                        &ev_up,
                                                        SshAsyncEvent::SftpOpFinished {
                                                            session_id: sid_up,
                                                            message: format!(
                                                                "已上传 {}（{}）",
                                                                remote_dest,
                                                                format_bytes_human(bytes)
                                                            ),
                                                            is_error: false,
                                                            refresh_dir,
                                                        },
                                                        &wk_up,
                                                    );
                                                }
                                                Err(err) => {
                                                    push_event(
                                                        &ev_up,
                                                        SshAsyncEvent::TransferUpdated {
                                                            task_id,
                                                            transferred: 0,
                                                            state: TransferState::Failed,
                                                            error: Some(err.clone()),
                                                        },
                                                        &wk_up,
                                                    );
                                                    push_event(
                                                        &ev_up,
                                                        SshAsyncEvent::SftpOpFinished {
                                                            session_id: sid_up,
                                                            message: format!("上传失败：{err}"),
                                                            is_error: true,
                                                            refresh_dir: None,
                                                        },
                                                        &wk_up,
                                                    );
                                                }
                                            }
                                        });
                                    }
                                    Some(RemoteSessionCommand::SftpMkdir(remote_dir)) => {
                                        let outcome = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client
                                                .create_dir(&remote_dir)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        let (message, is_error, refresh_dir) = match outcome {
                                            Ok(()) => (
                                                format!("已新建目录 {remote_dir}"),
                                                false,
                                                Some(parent_remote_path(&remote_dir)),
                                            ),
                                            Err(err) => (format!("新建目录失败：{err}"), true, None),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpOpFinished {
                                                session_id: sid.clone(),
                                                message,
                                                is_error,
                                                refresh_dir,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::SftpRemoveFile(remote_path)) => {
                                        let outcome = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client
                                                .remove_file(&remote_path)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        let (message, is_error, refresh_dir) = match outcome {
                                            Ok(()) => (
                                                format!("已删除文件 {remote_path}"),
                                                false,
                                                Some(parent_remote_path(&remote_path)),
                                            ),
                                            Err(err) => (format!("删除文件失败：{err}"), true, None),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpOpFinished {
                                                session_id: sid.clone(),
                                                message,
                                                is_error,
                                                refresh_dir,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::SftpRemoveDir(remote_dir)) => {
                                        let outcome = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client
                                                .remove_dir(&remote_dir)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        let (message, is_error, refresh_dir) = match outcome {
                                            Ok(()) => (
                                                format!("已删除空目录 {remote_dir}"),
                                                false,
                                                Some(parent_remote_path(&remote_dir)),
                                            ),
                                            Err(err) => (format!("删除目录失败（需为空目录）：{err}"), true, None),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpOpFinished {
                                                session_id: sid.clone(),
                                                message,
                                                is_error,
                                                refresh_dir,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::SftpRename { old_path, new_path }) => {
                                        let outcome = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client
                                                .rename(&old_path, &new_path)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        let (message, is_error, refresh_dir) = match outcome {
                                            Ok(()) => (
                                                format!("已重命名为 {new_path}"),
                                                false,
                                                Some(parent_remote_path(&new_path)),
                                            ),
                                            Err(err) => (format!("重命名失败：{err}"), true, None),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpOpFinished {
                                                session_id: sid.clone(),
                                                message,
                                                is_error,
                                                refresh_dir,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::SftpChmod { remote_path, mode }) => {
                                        let outcome = match ensure_sftp(&handle, &mut sftp_client).await {
                                            Ok(client) => client
                                                .set_permissions(&remote_path, mode)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Err(e) => Err(e),
                                        };
                                        let (message, is_error, refresh_dir) = match outcome {
                                            Ok(()) => (
                                                format!("已修改权限为 {:o}", mode & 0o7777),
                                                false,
                                                Some(parent_remote_path(&remote_path)),
                                            ),
                                            Err(err) => (format!("修改权限失败：{err}"), true, None),
                                        };
                                        push_event(
                                            &events,
                                            SshAsyncEvent::SftpOpFinished {
                                                session_id: sid.clone(),
                                                message,
                                                is_error,
                                                refresh_dir,
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::ZmodemStartReceive { download_dir }) => {
                                        let mut sess = ZmodemSession::new_receiver(&download_dir);
                                        if let Ok(reply) = sess.handle_frame(&mod_ssh::ZmodemFrame::new(
                                            mod_ssh::ZmodemFrameType::ZRQINIT,
                                            [0; 4],
                                        )) {
                                            let _ = channel.data(&reply[..]).await;
                                            if let Ok(mut g) = emu.lock() {
                                                let _ = g.take_zmodem_trigger();
                                            }
                                            active_zmodem = Some(ActiveZmodem::Receive(sess));
                                            push_event(
                                                &events,
                                                SshAsyncEvent::ZmodemProgress {
                                                    session_id: sid.clone(),
                                                    state: ZmodemState::ReceivingInit,
                                                    note: format!(
                                                        "已发送接收握手，等待远端传输（保存到 {}）",
                                                        download_dir.display()
                                                    ),
                                                    saved_files: Vec::new(),
                                                },
                                                &wake,
                                            );
                                        }
                                    }
                                    Some(RemoteSessionCommand::ZmodemStartSend { local_path }) => {
                                        let dir = local_path
                                            .parent()
                                            .unwrap_or_else(|| Path::new("."))
                                            .to_path_buf();
                                        let mut sess = ZmodemSession::new_sender(&dir);
                                        match sess.start_send_file(&local_path) {
                                            Ok(init_frame) => {
                                                let _ = channel.data(&init_frame[..]).await;
                                                if let Ok(mut g) = emu.lock() {
                                                    let _ = g.take_zmodem_trigger();
                                                }
                                                let fname = local_path
                                                    .file_name()
                                                    .and_then(|s| s.to_str())
                                                    .unwrap_or("文件")
                                                    .to_string();
                                                active_zmodem = Some(ActiveZmodem::Send(sess));
                                                push_event(
                                                    &events,
                                                    SshAsyncEvent::ZmodemProgress {
                                                        session_id: sid.clone(),
                                                        state: ZmodemState::SendingInit,
                                                        note: format!("已发起上传 {fname}，等待远端 rz 握手"),
                                                        saved_files: Vec::new(),
                                                    },
                                                    &wake,
                                                );
                                            }
                                            Err(err) => {
                                                push_event(
                                                    &events,
                                                    SshAsyncEvent::ZmodemProgress {
                                                        session_id: sid.clone(),
                                                        state: ZmodemState::Aborted,
                                                        note: format!("无法发起上传：{err}"),
                                                        saved_files: Vec::new(),
                                                    },
                                                    &wake,
                                                );
                                            }
                                        }
                                    }
                                    Some(RemoteSessionCommand::ZmodemCancel) => {
                                        let abort = if let Some(mut zm) = active_zmodem.take() {
                                            match &mut zm {
                                                ActiveZmodem::Receive(s) | ActiveZmodem::Send(s) => s.abort(),
                                            }
                                        } else {
                                            mod_ssh::encode_zcan_abort()
                                        };
                                        let _ = channel.data(&abort[..]).await;
                                        push_event(
                                            &events,
                                            SshAsyncEvent::ZmodemProgress {
                                                session_id: sid.clone(),
                                                state: ZmodemState::Aborted,
                                                note: "已取消 ZMODEM 传输".into(),
                                                saved_files: Vec::new(),
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::OpenTunnel { remote_host, remote_port }) => {
                                        match tunnel_broker
                                            .open_tunnel("ssh-ui", handle.clone(), remote_host.clone(), remote_port)
                                            .await
                                        {
                                            Ok(info) => {
                                                let list = tunnel_broker.list_tunnels().await;
                                                push_event(
                                                    &events,
                                                    SshAsyncEvent::TunnelsUpdated {
                                                        session_id: sid.clone(),
                                                        tunnels: list,
                                                        status: Some(format!(
                                                            "已建立本地转发 {} → {}:{}",
                                                            info.local_bind, info.remote_host, info.remote_port
                                                        )),
                                                    },
                                                    &wake,
                                                );
                                            }
                                            Err(err) => {
                                                let list = tunnel_broker.list_tunnels().await;
                                                push_event(
                                                    &events,
                                                    SshAsyncEvent::TunnelsUpdated {
                                                        session_id: sid.clone(),
                                                        tunnels: list,
                                                        status: Some(format!("建立端口转发失败：{err}")),
                                                    },
                                                    &wake,
                                                );
                                            }
                                        }
                                    }
                                    Some(RemoteSessionCommand::CloseTunnel { tunnel_id }) => {
                                        let _ = tunnel_broker.close_tunnel(&tunnel_id).await;
                                        let list = tunnel_broker.list_tunnels().await;
                                        push_event(
                                            &events,
                                            SshAsyncEvent::TunnelsUpdated {
                                                session_id: sid.clone(),
                                                tunnels: list,
                                                status: Some("已关闭本地端口转发".into()),
                                            },
                                            &wake,
                                        );
                                    }
                                    Some(RemoteSessionCommand::Disconnect) | None => {
                                        let _ = tunnel_broker.reclaim_for_module("ssh-ui").await;
                                        let _ = channel.eof().await;
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    let _ = tunnel_broker.reclaim_for_module("ssh-ui").await;
                    alive.store(false, Ordering::Relaxed);
                    push_event(
                        &events,
                        SshAsyncEvent::SessionStatus {
                            session_id: sid,
                            status: "会话已断开".into(),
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
            self.status_msg = "已提交动态验证码（未写入会话日志）".into();
        }
        window.focus(&self.canvas_focus);
    }

    pub fn dismiss_mfa_prompt(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        self.mfa_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        if let Some(tab) = self.active_tab_mut() {
            tab.mfa_prompt = None;
        }
        self.status_msg = "已关闭验证码提示".into();
        window.focus(&self.canvas_focus);
    }

    /// Sends a masked secret/password line directly to the active terminal with `mask_log = true`,
    /// never writing it to `ssh_logs/*.log` or `compose_history`.
    pub fn send_secret_compose(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let secret = Zeroizing::new(self.compose_secret_input.read(cx).value().to_string());
        self.compose_secret_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        if let Some(tab) = self.active_tab() {
            let payload = Zeroizing::new(format!("{}\r", secret.as_str()));
            match tab.send_raw(payload.as_str(), true) {
                Ok(()) => {
                    self.status_msg = "已私密发送（不记日志、不留历史）".into();
                    self.compose_secret_mode = false;
                }
                Err(e) => {
                    self.status_msg = format!("发送失败：{e}");
                }
            }
        }
        window.focus(&self.canvas_focus);
    }

    /// Direct keyboard interaction when the terminal canvas has focus.
    /// Automatically redacts logging whenever the active prompt asks for a password/OTP.
    pub fn handle_canvas_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) -> bool {
        if self.term_ime.read(cx).has_marked_text() {
            return false;
        }
        let ks = &event.keystroke;
        #[cfg(target_os = "macos")]
        {
            if ks.modifiers.platform {
                if ks.key.eq_ignore_ascii_case("c")
                    && !ks.modifiers.control
                    && !ks.modifiers.alt
                    && self.copy_term_selection(cx)
                {
                    return true;
                }
                if ks.key.eq_ignore_ascii_case("v")
                    && !ks.modifiers.control
                    && !ks.modifiers.alt
                    && let Some(item) = cx.read_from_clipboard()
                    && let Some(text) = item.text()
                    && !text.is_empty()
                {
                    self.handle_canvas_paste(&text, window, cx);
                    return true;
                }
                return false;
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if ks.modifiers.control && ks.modifiers.shift {
                if ks.key.eq_ignore_ascii_case("c") && self.copy_term_selection(cx) {
                    return true;
                }
                if ks.key.eq_ignore_ascii_case("v")
                    && let Some(item) = cx.read_from_clipboard()
                    && let Some(text) = item.text()
                    && !text.is_empty()
                {
                    self.handle_canvas_paste(&text, window, cx);
                    return true;
                }
                return false;
            }
        }

        // Plain printable keys (no Ctrl/Alt/Platform) flow through GPUI's native EntityInputHandler
        // (`SshImeBridge`) so both ASCII typing and macOS/Windows CJK IME work directly on canvas!
        let is_control_key = matches!(
            ks.key.as_str(),
            "enter"
                | "return"
                | "backspace"
                | "delete"
                | "escape"
                | "tab"
                | "up"
                | "down"
                | "left"
                | "right"
                | "home"
                | "end"
                | "pageup"
                | "pagedown"
                | "f1"
                | "f2"
                | "f3"
                | "f4"
                | "f5"
                | "f6"
                | "f7"
                | "f8"
                | "f9"
                | "f10"
                | "f11"
                | "f12"
        );
        if !is_control_key
            && !ks.modifiers.control
            && !ks.modifiers.alt
            && !ks.modifiers.platform
        {
            return false;
        }

        let Some(tab) = self.active_tab() else {
            return false;
        };
        let app_cursor = tab.app_cursor_mode();
        let Some(seq) = keystroke_to_pty_sequence_with_mode(ks, app_cursor) else {
            return false;
        };
        let prompt_line = tab.cursor_line_text();
        let mask_log = looks_like_password_prompt(&prompt_line);
        let _ = tab.send_raw(&seq, mask_log);
        self.clear_term_selection();
        if let Some(t) = self.active_tab_mut() {
            t.scroll_to_bottom();
        }
        true
    }

    pub fn send_canvas_sequence(&mut self, seq: &str) -> bool {
        let Some(tab) = self.active_tab() else {
            return false;
        };
        let prompt_line = tab.cursor_line_text();
        let mask_log = looks_like_password_prompt(&prompt_line);
        let _ = tab.send_raw(seq, mask_log);
        if let Some(t) = self.active_tab_mut() {
            t.scroll_to_bottom();
        }
        true
    }

    fn handle_canvas_paste(
        &mut self,
        text: &str,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        let prompt_line = tab.cursor_line_text();
        let is_secret_prompt = looks_like_password_prompt(&prompt_line);
        if is_secret_prompt {
            let single = text.trim_end_matches(['\r', '\n']);
            let _ = tab.send_raw(single, true);
            self.status_msg = "已私密粘贴到终端（不落盘日志）".into();
            return;
        }
        let in_alt_screen = tab.alt_screen_mode();
        let is_multiline = text.contains('\n') || text.contains('\r');
        let is_risky = !matches!(
            self.safety_guard.check_command(text, &tab.env),
            SafetyCheckResult::Safe
        );
        // Inside interactive TUIs (vim/nano/tmux/less), paste directly using bracketed paste
        // instead of hijacking focus down to the Compose Bar!
        if in_alt_screen && !self.broadcast.is_enabled() {
            if tab.bracketed_paste_mode() {
                let sanitized = text.replace("\x1b[201~", "");
                let wrapped = format!("\x1b[200~{sanitized}\x1b[201~");
                let _ = tab.send_raw(&wrapped, false);
            } else {
                let _ = tab.send_raw(text, false);
            }
            return;
        }
        if is_risky || self.broadcast.is_enabled() || (is_multiline && !tab.bracketed_paste_mode())
        {
            self.compose_collapsed = false;
            self.fill_compose_bar(text, "剪贴板粘贴", window, cx);
            self.compose_input.update(cx, |i, cx| i.focus(window, cx));
        } else if tab.bracketed_paste_mode() {
            let sanitized = text.replace("\x1b[201~", "");
            let wrapped = format!("\x1b[200~{sanitized}\x1b[201~");
            let _ = tab.send_raw(&wrapped, false);
        } else {
            let _ = tab.send_raw(text, false);
        }
    }

    pub fn step_compose_history(
        &mut self,
        older: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if self.compose_history.is_empty() {
            return;
        }
        let len = self.compose_history.len();
        let next_idx = if older {
            match self.compose_history_idx {
                None => Some(len - 1),
                Some(0) => Some(0),
                Some(i) => Some(i - 1),
            }
        } else {
            match self.compose_history_idx {
                None => None,
                Some(i) if i + 1 >= len => None,
                Some(i) => Some(i + 1),
            }
        };
        self.compose_history_idx = next_idx;
        let val = next_idx
            .and_then(|i| self.compose_history.get(i))
            .cloned()
            .unwrap_or_default();
        self.pending_confirm = None;
        self.compose_input
            .update(cx, |i, cx| i.set_value(val, window, cx));
    }

    fn record_compose_history(&mut self, cmd: &str, mask_log: bool) {
        let trimmed = cmd.trim();
        if mask_log || trimmed.is_empty() {
            return;
        }
        if self.compose_history.last().map(String::as_str) != Some(trimmed) {
            self.compose_history.push(trimmed.to_string());
            if self.compose_history.len() > 100 {
                self.compose_history.remove(0);
            }
        }
        self.compose_history_idx = None;
    }

    /// Evaluate SafetyGuard + BroadcastCoordinator before dispatching command from Compose Bar.
    pub fn request_dispatch_compose(
        &mut self,
        is_broadcast: bool,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        if self.compose_secret_mode {
            self.send_secret_compose(window, cx);
            return;
        }
        let cmd = self
            .compose_input
            .read(cx)
            .value()
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if cmd.trim().is_empty() {
            self.status_msg = "请先输入命令".into();
            return;
        }
        let outcome = self.evaluate_dispatch(&cmd, is_broadcast);
        match outcome {
            DispatchDecision::Error(msg) => {
                self.status_msg = msg;
            }
            DispatchDecision::NeedsConfirm(pending) => {
                self.status_msg = format!(
                    "需确认后再发送（影响 {} 台）",
                    pending.target_names.len()
                );
                self.pending_confirm = Some(pending);
            }
            DispatchDecision::SendNow {
                target_ids,
                target_names,
            } => {
                let mask = self
                    .active_tab()
                    .is_some_and(|t| looks_like_password_prompt(&t.cursor_line_text()));
                self.execute_command_on_targets(&cmd, &target_ids, &target_names, mask);
                self.record_compose_history(&cmd, mask);
                self.compose_draft_source = None;
                self.compose_draft_warn = None;
                self.compose_force_confirm = false;
                self.last_sent_info = Some(format!("{} 已发送", chrono::Local::now().format("%H:%M")));
                self.compose_input
                    .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            }
        }
    }

    pub fn confirm_pending_dispatch(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let Some(pending) = self.pending_confirm.take() else {
            return;
        };
        let mask = self
            .active_tab()
            .is_some_and(|t| looks_like_password_prompt(&t.cursor_line_text()));
        self.execute_command_on_targets(
            &pending.command,
            &pending.target_ids,
            &pending.target_names,
            mask,
        );
        self.record_compose_history(&pending.command, mask);
        self.compose_draft_source = None;
        self.compose_draft_warn = None;
        self.compose_force_confirm = false;
        self.last_sent_info = Some(format!("{} 已发送", chrono::Local::now().format("%H:%M")));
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
                return DispatchDecision::Error("多终端广播当前未开启".into());
            }
            let plan = self.broadcast.plan_dispatch();
            if plan.active_targets.is_empty() {
                return DispatchDecision::Error(format!(
                    "无可用广播目标（未就绪 {} 台，已静默 {} 台）",
                    plan.skipped_not_ready.len(),
                    plan.skipped_muted.len()
                ));
            }
            let mut reasons = Vec::new();
            let mut is_prod = plan.requires_prod_confirm;
            if plan.requires_prod_confirm {
                reasons.push(format!(
                    "将同步影响 {} 台生产主机：{}",
                    plan.affected_prod_names.len(),
                    plan.affected_prod_names.join("、")
                ));
            }
            if self.compose_force_confirm {
                reasons.push("运维手册标记该命令需执行前二次确认".into());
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
                    "当前没有活跃终端会话，请先打开本机终端或连接主机".into(),
                );
            };
            let mut reasons = Vec::new();
            let mut is_prod = is_prod_env(&tab.env);
            if let SafetyCheckResult::NeedsConfirmation {
                reason,
                is_prod: p,
                ..
            } = self.safety_guard.check_command(cmd, &tab.env)
            {
                is_prod = is_prod || p;
                reasons.push(reason);
            }
            if self.compose_force_confirm {
                reasons.push("运维手册标记该命令需执行前二次确认".into());
            }
            if !reasons.is_empty() {
                DispatchDecision::NeedsConfirm(PendingCommandConfirm {
                    command: cmd.to_string(),
                    is_broadcast: false,
                    target_ids: vec![tab.id.clone()],
                    target_names: vec![tab.title.clone()],
                    reasons,
                    is_prod,
                })
            } else {
                DispatchDecision::SendNow {
                    target_ids: vec![tab.id.clone()],
                    target_names: vec![tab.title.clone()],
                }
            }
        }
    }

    fn execute_command_on_targets(
        &mut self,
        cmd: &str,
        target_ids: &[String],
        target_names: &[String],
        mask_log: bool,
    ) {
        let payload = format!("{cmd}\r");
        let mut ok_count = 0usize;
        for id in target_ids {
            if let Some(tab) = self.tabs.iter().find(|t| &t.id == id)
                && tab.send_raw(&payload, mask_log).is_ok()
            {
                ok_count += 1;
            }
        }
        self.status_msg = if mask_log {
            "已私密发送（不记日志）".into()
        } else {
            format!(
                "已发送到 {ok_count}/{} 个终端（{}）",
                target_ids.len(),
                target_names.join("、")
            )
        };
    }

    pub fn send_control_to_active(&mut self, seq: &str, label: &str) {
        if let Some(tab) = self.active_tab() {
            match tab.send_raw(seq, false) {
                Ok(()) => self.status_msg = format!("已发送 {label} 到 {}", tab.title),
                Err(e) => self.status_msg = format!("发送失败：{e}"),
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
            self.status_msg = format!("正在刷新 {} 的主机状态指标...", tab.title);
        }
    }

    pub fn open_tunnel_from_form(&mut self, cx: &mut Context<AtelierApp>) {
        let rhost = self.tunnel_rhost_input.read(cx).value().trim().to_string();
        let rport_raw = self.tunnel_rport_input.read(cx).value().trim().to_string();
        if rhost.is_empty() {
            self.status_msg = "请填写转发目标地址".into();
            return;
        }
        let Some(rport) = rport_raw.parse::<u16>().ok().filter(|&p| p > 0) else {
            self.status_msg = "转发目标端口必须为 1–65535 之间的整数".into();
            return;
        };
        let Some(tab) = self.active_tab() else {
            self.status_msg = "请先连接远程主机后再建立端口转发".into();
            return;
        };
        match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => {
                let _ = cmd_tx.send(RemoteSessionCommand::OpenTunnel {
                    remote_host: rhost.clone(),
                    remote_port: rport,
                });
                self.status_msg = format!("正在建立本地转发 → {rhost}:{rport}...");
            }
            TerminalBackend::Local(_) => {
                self.status_msg = "本机终端不支持 SSH 端口转发，请切换到远程主机".into();
            }
        }
    }

    pub fn close_tunnel(&mut self, tunnel_id: String) {
        if let Some(tab) = self.active_tab()
            && let TerminalBackend::Remote { cmd_tx, .. } = &tab.backend
        {
            let _ = cmd_tx.send(RemoteSessionCommand::CloseTunnel { tunnel_id });
        }
    }

    pub fn trigger_sftp_list(&mut self, remote_dir: String) {
        let (tab_id, tx) = match self.active_tab() {
            Some(tab) => match &tab.backend {
                TerminalBackend::Remote { cmd_tx, .. } => (tab.id.clone(), Some(cmd_tx.clone())),
                TerminalBackend::Local(_) => {
                    self.sftp_status_is_error = false;
                    self.sftp_status = "当前为本机终端；连接远程主机后可浏览远端文件".into();
                    return;
                }
            },
            None => {
                self.sftp_status_is_error = false;
                self.sftp_status = "暂无活跃远程会话".into();
                return;
            }
        };
        if let Some(cmd_tx) = tx {
            self.sftp_tab_id = Some(tab_id);
            self.sftp_busy = true;
            self.sftp_status_is_error = false;
            self.remote_sftp_dir = remote_dir.clone();
            let _ = cmd_tx.send(RemoteSessionCommand::SftpListDir(remote_dir));
        }
    }

    pub fn trigger_sftp_open_edit(&mut self, remote_path: String) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        let tab_id = tab.id.clone();
        let tx = match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        };
        if let Some(cmd_tx) = tx {
            self.sftp_tab_id = Some(tab_id);
            self.sftp_busy = true;
            self.sftp_status_is_error = false;
            self.sftp_status = format!("正在读取 {remote_path}（最大支持 5 MB 文本）...");
            let _ = cmd_tx.send(RemoteSessionCommand::SftpOpenEdit(remote_path));
        }
    }

    pub fn trigger_sftp_save_edit(&mut self, cx: &mut Context<AtelierApp>) {
        // Guard against cross-tab write leakage!
        if self.sftp_tab_id != self.active_tab_id {
            self.remote_edit_handle = None;
            self.sftp_status_is_error = true;
            self.sftp_status = "已切换会话，取消写入以防止误写其他主机".into();
            return;
        }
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
            self.sftp_status_is_error = false;
            self.sftp_status = format!("正在安全保存 {}（含防覆盖校验与备份回滚）...", handle.remote_path);
            let _ = cmd_tx.send(RemoteSessionCommand::SftpSaveEdit { handle, new_text });
        }
    }

    pub fn trigger_sftp_download(&mut self, entry: &SftpEntry) {
        let local_dest = match unique_non_clobbering_path(&self.local_sftp_dir, &entry.name) {
            Ok(p) => p,
            Err(err) => {
                self.sftp_status_is_error = true;
                self.sftp_status = format!("已拦截不安全下载：{err}");
                return;
            }
        };
        self.trigger_sftp_download_to(entry, local_dest);
    }

    pub fn trigger_sftp_download_to(&mut self, entry: &SftpEntry, local_dest: PathBuf) {
        let tx = self.active_tab().and_then(|tab| match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        });
        if let Some(cmd_tx) = tx {
            let task_id = self.transfer_queue.enqueue(
                TransferDirection::Download,
                local_dest.clone(),
                entry.path.clone(),
                entry.size_bytes,
            );
            let _ = cmd_tx.send(RemoteSessionCommand::SftpDownloadText {
                task_id,
                remote_path: entry.path.clone(),
                local_dest: local_dest.clone(),
            });
            self.sftp_status_is_error = false;
            self.sftp_status = format!("正在下载 {} → {}", entry.name, local_dest.display());
        }
    }

    pub fn trigger_sftp_upload_local(&mut self, local_path_raw: String) -> bool {
        let trimmed = local_path_raw.trim();
        if trimmed.is_empty() {
            self.sftp_status_is_error = true;
            self.sftp_status = "请先填写要上传的本机文件路径".into();
            return false;
        }
        let local_path = expand_tilde(trimmed);
        if !local_path.is_file() {
            self.sftp_status_is_error = true;
            self.sftp_status = format!("本机文件不存在或不可读：{}", local_path.display());
            return false;
        }
        let Some(file_name) = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
        else {
            self.sftp_status_is_error = true;
            self.sftp_status = "无法解析本机文件名".into();
            return false;
        };
        let tx = match self.active_tab() {
            Some(tab) => match &tab.backend {
                TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
                TerminalBackend::Local(_) => {
                    self.sftp_status_is_error = true;
                    self.sftp_status = "本机终端不支持远端上传，请先连接远程主机".into();
                    return false;
                }
            },
            None => {
                self.sftp_status_is_error = true;
                self.sftp_status = "暂无活跃远程会话".into();
                return false;
            }
        };
        if let Some(cmd_tx) = tx {
            let size_bytes = std::fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0);
            let remote_dest = join_remote_path(&self.remote_sftp_dir, file_name);
            let task_id = self.transfer_queue.enqueue(
                TransferDirection::Upload,
                local_path.clone(),
                remote_dest.clone(),
                size_bytes,
            );
            self.sftp_status_is_error = false;
            self.sftp_status = format!("已开始后台流式上传 {file_name} → {remote_dest}");
            let _ = cmd_tx.send(RemoteSessionCommand::SftpUploadLocalFile {
                task_id,
                local_path,
                remote_dest,
            });
            return true;
        }
        false
    }

    pub fn trigger_sftp_mkdir(&mut self, dir_name_raw: String) -> bool {
        let name = dir_name_raw.trim();
        if name.is_empty() {
            self.sftp_status_is_error = true;
            self.sftp_status = "请输入要新建的远端目录名".into();
            return false;
        }
        let tx = match self.active_tab() {
            Some(tab) => match &tab.backend {
                TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
                TerminalBackend::Local(_) => {
                    self.sftp_status_is_error = true;
                    self.sftp_status = "本机终端不支持新建远端目录".into();
                    return false;
                }
            },
            None => {
                self.sftp_status_is_error = true;
                self.sftp_status = "暂无活跃远程会话".into();
                return false;
            }
        };
        if let Some(cmd_tx) = tx {
            let target = join_remote_path(&self.remote_sftp_dir, name);
            self.sftp_busy = true;
            self.sftp_status_is_error = false;
            self.sftp_status = format!("正在创建目录 {target}...");
            let _ = cmd_tx.send(RemoteSessionCommand::SftpMkdir(target));
            return true;
        }
        false
    }

    pub fn trigger_sftp_remove(&mut self, remote_path: String, is_dir: bool) {
        self.sftp_pending_delete_path = None;
        self.sftp_pending_delete_is_dir = false;
        if self.sftp_tab_id != self.active_tab_id {
            self.sftp_status_is_error = true;
            self.sftp_status = "已切换会话，已取消删除以防误删其他主机文件".into();
            return;
        }
        let tx = self.active_tab().and_then(|tab| match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        });
        if let Some(cmd_tx) = tx {
            self.sftp_busy = true;
            self.sftp_status_is_error = false;
            if is_dir {
                self.sftp_status = format!("正在删除空目录 {remote_path}...");
                let _ = cmd_tx.send(RemoteSessionCommand::SftpRemoveDir(remote_path));
            } else {
                self.sftp_status = format!("正在删除文件 {remote_path}...");
                let _ = cmd_tx.send(RemoteSessionCommand::SftpRemoveFile(remote_path));
            }
        } else {
            self.sftp_status_is_error = true;
            self.sftp_status = "当前无远程会话，无法删除".into();
        }
    }

    pub fn begin_sftp_rename(
        &mut self,
        remote_path: String,
        current_name: String,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.sftp_chmod_target = None;
        self.sftp_pending_delete_path = None;
        self.sftp_rename_target = Some(remote_path);
        self.sftp_rename_input
            .update(cx, |i, cx| {
                i.set_value(current_name, window, cx);
                i.focus(window, cx);
            });
    }

    pub fn confirm_sftp_rename(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let Some(old_path) = self.sftp_rename_target.take() else {
            return;
        };
        let new_name = self.sftp_rename_input.read(cx).value().trim().to_string();
        self.sftp_rename_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        if new_name.is_empty() || new_name.contains('/') || new_name == "." || new_name == ".." {
            self.sftp_status_is_error = true;
            self.sftp_status = "请输入有效的新名称（不能包含斜杠）".into();
            return;
        }
        if self.sftp_tab_id != self.active_tab_id {
            self.sftp_status_is_error = true;
            self.sftp_status = "已切换会话，已取消重命名".into();
            return;
        }
        let parent = parent_remote_path(&old_path);
        let new_path = join_remote_path(&parent, &new_name);
        let tx = self.active_tab().and_then(|tab| match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        });
        if let Some(cmd_tx) = tx {
            self.sftp_busy = true;
            self.sftp_status_is_error = false;
            self.sftp_status = format!("正在重命名为 {new_name}...");
            let _ = cmd_tx.send(RemoteSessionCommand::SftpRename { old_path, new_path });
        }
    }

    pub fn begin_sftp_chmod(
        &mut self,
        remote_path: String,
        current_perms: u32,
        window: &mut Window,
        cx: &mut Context<AtelierApp>,
    ) {
        self.sftp_rename_target = None;
        self.sftp_pending_delete_path = None;
        self.sftp_chmod_target = Some(remote_path);
        let octal = format!("{:03o}", current_perms & 0o777);
        self.sftp_chmod_input
            .update(cx, |i, cx| {
                i.set_value(octal, window, cx);
                i.focus(window, cx);
            });
    }

    pub fn confirm_sftp_chmod(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let Some(remote_path) = self.sftp_chmod_target.take() else {
            return;
        };
        let raw = self.sftp_chmod_input.read(cx).value().trim().to_string();
        self.sftp_chmod_input
            .update(cx, |i, cx| i.set_value(String::new(), window, cx));
        let Ok(mode) = u32::from_str_radix(raw.trim_start_matches('0').max("0"), 8)
            .or_else(|_| u32::from_str_radix(&raw, 8))
        else {
            self.sftp_status_is_error = true;
            self.sftp_status = "权限格式无效，请输入八进制如 644 或 755".into();
            return;
        };
        if self.sftp_tab_id != self.active_tab_id {
            self.sftp_status_is_error = true;
            self.sftp_status = "已切换会话，已取消权限修改".into();
            return;
        }
        let tx = self.active_tab().and_then(|tab| match &tab.backend {
            TerminalBackend::Remote { cmd_tx, .. } => Some(cmd_tx.clone()),
            TerminalBackend::Local(_) => None,
        });
        if let Some(cmd_tx) = tx {
            self.sftp_busy = true;
            self.sftp_status_is_error = false;
            self.sftp_status = format!("正在更新权限为 {:03o}...", mode & 0o7777);
            let _ = cmd_tx.send(RemoteSessionCommand::SftpChmod { remote_path, mode });
        }
    }

    pub fn zmodem_prepare_receive(&mut self) {
        let _ = std::fs::create_dir_all(&self.zmodem_download_dir);
        let dir = self.zmodem_download_dir.clone();
        if let Some(tab) = self.active_tab_mut() {
            tab.dismissed_zmodem = None;
            match &tab.backend {
                TerminalBackend::Remote { cmd_tx, .. } => {
                    let _ = cmd_tx.send(RemoteSessionCommand::ZmodemStartReceive {
                        download_dir: dir.clone(),
                    });
                    tab.zmodem_state = ZmodemState::ReceivingInit;
                    let msg = format!("已准备接收文件 · 保存目录 {}", dir.display());
                    tab.zmodem_note = msg.clone();
                    self.zmodem_status = msg.clone();
                    self.status_msg = msg;
                }
                TerminalBackend::Local(_) => {
                    self.zmodem_status = "请先连接到远程主机后再使用 ZMODEM 传输".into();
                }
            }
        }
    }

    pub fn zmodem_start_send(&mut self, window: &mut Window, cx: &mut Context<AtelierApp>) {
        let raw = self.zmodem_upload_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            self.zmodem_status = "请先填写要发送的本机文件路径".into();
            return;
        }
        let local_path = expand_tilde(&raw);
        if !local_path.is_file() {
            self.zmodem_status = format!("本地文件不存在：{}", local_path.display());
            return;
        }
        if let Some(tab) = self.active_tab_mut() {
            tab.dismissed_zmodem = None;
            match &tab.backend {
                TerminalBackend::Remote { cmd_tx, .. } => {
                    let _ = cmd_tx.send(RemoteSessionCommand::ZmodemStartSend {
                        local_path: local_path.clone(),
                    });
                    tab.zmodem_state = ZmodemState::SendingInit;
                    let msg = format!("正在通过 ZMODEM 发送 {}", local_path.display());
                    tab.zmodem_note = msg.clone();
                    self.zmodem_status = msg.clone();
                    self.status_msg = msg;
                    self.zmodem_upload_input
                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                }
                TerminalBackend::Local(_) => {
                    self.zmodem_status = "请先连接到远程主机后再使用 ZMODEM 上传".into();
                }
            }
        }
    }

    pub fn zmodem_cancel_transfer(&mut self) {
        if let Some(tab) = self.active_tab_mut() {
            tab.zmodem_state = ZmodemState::Aborted;
            tab.zmodem_note = "已取消传输".into();
            match &tab.backend {
                TerminalBackend::Remote { cmd_tx, .. } => {
                    let _ = cmd_tx.send(RemoteSessionCommand::ZmodemCancel);
                }
                TerminalBackend::Local(sess) => {
                    let abort = mod_ssh::encode_zcan_abort();
                    let _ = sess.write_input(&String::from_utf8_lossy(&abort));
                }
            }
        }
        self.zmodem_status = "已取消传输".into();
        self.status_msg = self.zmodem_status.clone();
    }

    pub fn zmodem_reset(&mut self, trigger: Option<ZmodemTrigger>) {
        if let Some(tab) = self.active_tab_mut() {
            if let TerminalBackend::Remote { emu, .. } = &tab.backend
                && let Ok(mut g) = emu.lock()
            {
                let _ = g.take_zmodem_trigger();
            }
            tab.dismissed_zmodem = trigger;
            tab.zmodem_state = ZmodemState::Idle;
            tab.zmodem_note.clear();
        }
        self.zmodem_session = ZmodemSession::new_receiver(&self.zmodem_download_dir);
        self.zmodem_status.clear();
    }

    pub fn refresh_diagnose_preview(&mut self) {
        if let Some(tab) = self.active_tab_mut() {
            tab.sync_scrollback();
        }
        let Some(tab) = self.active_tab() else {
            self.diagnose_tab_id = None;
            self.diagnose_preview.clear();
            self.diagnose_status = "当前无活跃终端会话".into();
            return;
        };
        let tid = tab.id.clone();
        let (_, all_lines) = tab.all_lines_with_snapshot();
        let sanitized = capture_sanitized_terminal_tail(&all_lines, DIAGNOSE_TAIL_LINES);
        let line_count = if sanitized.is_empty() {
            0
        } else {
            sanitized.lines().count()
        };
        self.diagnose_tab_id = Some(tid);
        self.diagnose_preview = sanitized;
        self.diagnose_status = if line_count == 0 {
            "当前终端尚无可见输出，请先执行命令后再抓取".into()
        } else {
            format!("已抓取末尾 {line_count} 行并完成凭据脱敏预览")
        };
    }

    /// Cached terminal search lookup: avoids rescanning 2000+ lines on every render frame!
    pub fn cached_search_matches_for_active(&mut self, query: &str) -> Vec<usize> {
        let q = query.trim().to_string();
        if q.is_empty() {
            return Vec::new();
        }
        let Some(tab) = self.active_tab() else {
            return Vec::new();
        };
        let key = (tab.id.clone(), tab.bytes_received(), q.clone());
        if self.cached_search_key.as_ref() == Some(&key) {
            return self.cached_search_matches.clone();
        }
        let (_, all_lines) = tab.all_lines_with_snapshot();
        let matches = find_terminal_matching_lines(&all_lines, &q);
        self.cached_search_key = Some(key);
        self.cached_search_matches = matches.clone();
        matches
    }

    pub fn step_search_match(&mut self, query: &str, forward: bool) {
        let matches = self.cached_search_matches_for_active(query);
        if matches.is_empty() {
            self.search_match_idx = 0;
            self.search_has_stepped = false;
            return;
        }
        let total = matches.len();
        let next = if !self.search_has_stepped {
            // First click on "下一个" lands on match #0 instead of skipping it!
            self.search_has_stepped = true;
            if forward { 0 } else { total - 1 }
        } else {
            let cur = self.search_match_idx % total;
            if forward {
                (cur + 1) % total
            } else if cur == 0 {
                total - 1
            } else {
                cur - 1
            }
        };
        let target_line = matches[next];
        if let Some(tab) = self.active_tab_mut() {
            tab.sync_scrollback();
            let (snap, all_lines) = tab.all_lines_with_snapshot();
            let max_off = tab.history_lines.len();
            tab.scroll_offset =
                scroll_offset_for_line(all_lines.len(), snap.rows.max(1), max_off, target_line);
        }
        self.search_match_idx = next;
    }

    pub fn navigate_local_sftp(&mut self, dir: PathBuf) {
        if dir.is_dir() {
            self.local_entries = read_local_dir(&dir, self.sftp_show_hidden);
            self.local_sftp_dir = dir;
        }
    }

    pub fn toggle_sftp_hidden(&mut self) {
        self.sftp_show_hidden = !self.sftp_show_hidden;
        self.local_entries = read_local_dir(&self.local_sftp_dir, self.sftp_show_hidden);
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
                    // Never let a background tab's status message overwrite the active tab's status!
                    if self.active_tab_id.as_deref() == Some(session_id.as_str()) {
                        self.status_msg = status;
                    }
                }
                SshAsyncEvent::TofuChallenge { challenge } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == challenge.session_id) {
                        tab.status_text = if challenge.is_mismatch {
                            "主机指纹变更，连接已拦截".into()
                        } else {
                            "等待首次信任主机指纹".into()
                        };
                        tab.shell_ready = false;
                        self.broadcast.set_shell_ready(&challenge.session_id, false);
                    }
                    self.status_msg = if challenge.is_mismatch {
                        format!("安全警告：{} 的主机指纹已变更", challenge.host_port)
                    } else {
                        format!("首次连接 {}，请核对主机指纹", challenge.host_port)
                    };
                    self.pending_tofu = Some(*challenge);
                }
                SshAsyncEvent::MfaPrompt { session_id, label } => {
                    let is_active = self.active_tab_id.as_deref() == Some(session_id.as_str());
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == session_id) {
                        tab.mfa_prompt = label.clone();
                    }
                    if let Some(l) = label
                        && is_active
                    {
                        self.status_msg = format!("4A 请求交互认证：{l}");
                        self.mfa_input.update(cx, |i, cx| i.focus(window, cx));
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
                SshAsyncEvent::ZmodemProgress {
                    session_id,
                    state,
                    note,
                    saved_files,
                } => {
                    let mut final_note = note;
                    if !saved_files.is_empty() {
                        let names: Vec<String> = saved_files
                            .iter()
                            .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
                            .map(String::from)
                            .collect();
                        final_note = format!("已保存：{}", names.join("、"));
                        self.local_entries =
                            read_local_dir(&self.local_sftp_dir, self.sftp_show_hidden);
                    }
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == session_id) {
                        tab.zmodem_state = state;
                        tab.zmodem_note = final_note.clone();
                    }
                    if self.active_tab_id.as_deref() == Some(session_id.as_str()) {
                        self.zmodem_status = final_note.clone();
                        self.status_msg = final_note;
                    }
                }
                SshAsyncEvent::TunnelsUpdated {
                    session_id,
                    tunnels,
                    status,
                } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == session_id) {
                        tab.active_tunnels = tunnels;
                    }
                    if let Some(msg) = status
                        && self.active_tab_id.as_deref() == Some(session_id.as_str())
                    {
                        self.status_msg = msg;
                    }
                }
                SshAsyncEvent::SftpDirListed {
                    session_id,
                    path,
                    entries,
                } => {
                    if self.active_tab_id.as_deref() == Some(session_id.as_str())
                        && self.sftp_tab_id.as_deref() == Some(session_id.as_str())
                    {
                        self.sftp_busy = false;
                        match entries {
                            Ok(list) => {
                                self.remote_sftp_dir = path.clone();
                                self.remote_sftp_path_input
                                    .update(cx, |i, cx| i.set_value(path.clone(), window, cx));
                                self.sftp_status_is_error = false;
                                self.sftp_status = format!("目录 {path}（{} 项）", list.len());
                                self.remote_entries = list;
                            }
                            Err(e) => {
                                self.sftp_status_is_error = true;
                                self.sftp_status = format!("读取目录失败：{e}");
                            }
                        }
                    }
                }
                SshAsyncEvent::SftpEditLoaded { session_id, result } => {
                    if self.active_tab_id.as_deref() == Some(session_id.as_str())
                        && self.sftp_tab_id.as_deref() == Some(session_id.as_str())
                    {
                        self.sftp_busy = false;
                        match result {
                            Ok(handle) => {
                                self.sftp_status_is_error = false;
                                self.sftp_status = format!(
                                    "已打开 {}（{}）",
                                    handle.remote_path,
                                    format_bytes_human(handle.size_bytes)
                                );
                                let text = handle.content.clone();
                                self.remote_edit_input
                                    .update(cx, |i, cx| i.set_value(text, window, cx));
                                self.remote_edit_handle = Some(handle);
                            }
                            Err(e) => {
                                self.sftp_status_is_error = true;
                                self.sftp_status = format!("打开文件失败：{e}");
                            }
                        }
                    }
                }
                SshAsyncEvent::SftpEditSaved {
                    session_id,
                    remote_path,
                    result,
                } => {
                    if self.active_tab_id.as_deref() == Some(session_id.as_str())
                        && self.sftp_tab_id.as_deref() == Some(session_id.as_str())
                    {
                        self.sftp_busy = false;
                        match result {
                            Ok(()) => {
                                self.sftp_status_is_error = false;
                                self.sftp_status = format!("已安全保存 {remote_path}");
                                self.remote_edit_handle = None;
                            }
                            Err(e) => {
                                self.sftp_status_is_error = true;
                                self.sftp_status = format!("保存被拒绝：{e}");
                            }
                        }
                    }
                }
                SshAsyncEvent::SftpOpFinished {
                    session_id,
                    message,
                    is_error,
                    refresh_dir,
                } => {
                    if self.active_tab_id.as_deref() == Some(session_id.as_str())
                        && self.sftp_tab_id.as_deref() == Some(session_id.as_str())
                    {
                        self.sftp_busy = false;
                        self.sftp_status_is_error = is_error;
                        self.sftp_status = message.clone();
                        self.status_msg = message;
                        if let Some(dir) = refresh_dir {
                            self.trigger_sftp_list(dir);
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
                        self.local_entries =
                            read_local_dir(&self.local_sftp_dir, self.sftp_show_hidden);
                    }
                }
            }
        }

        // Drain AI terminal diagnosis results (strictly discarding stale results from other tabs!)
        while let Ok((res_tab_id, res)) = self.diagnose_rx.try_recv() {
            if self.active_tab_id.as_deref() != Some(res_tab_id.as_str()) {
                continue;
            }
            self.diagnose_busy = false;
            match res {
                Ok(diag) => {
                    let msg = format!(
                        "诊断完成 · 生成 {} 条建议排查命令",
                        diag.suggested_commands.len()
                    );
                    self.diagnose_status = msg.clone();
                    self.status_msg = msg;
                    self.diagnose_result = Some(diag);
                }
                Err(err) => {
                    self.diagnose_status = format!("AI 诊断失败：{err}");
                    self.status_msg = self.diagnose_status.clone();
                }
            }
        }

        // Keep per-tab scrollback synced & automatically mark exited sessions not-ready in BroadcastCoordinator!
        for tab in &mut self.tabs {
            tab.sync_scrollback();
            let alive_now = tab.is_alive();
            if tab.last_known_alive && !alive_now {
                tab.last_known_alive = false;
                tab.shell_ready = false;
                if !tab.is_remote() {
                    tab.status_text = "本机终端已退出".into();
                }
                self.broadcast.set_shell_ready(&tab.id, false);
            }
        }

        // Sync OSC 7 CWD follow for SFTP sidebar
        if self.sftp_mode != SftpViewMode::Hidden
            && self.sftp_follow_osc7
            && let Some(tab) = self.active_tab()
            && tab.is_remote()
            && self.sftp_tab_id.as_deref() == Some(tab.id.as_str())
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

impl AtelierApp {
    /// Saves a newly added or edited SSH host, validating port strictly (`1..=65535`) and optionally
    /// saving a freshly entered password/private-key directly into `VaultManager` under `SecretScope::Ssh`.
    pub fn ssh_save_host_from_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.ssh.new_host_name_input.read(cx).value().trim().to_string();
        let group = self.ssh.new_host_group_input.read(cx).value().trim().to_string();
        let addr = self.ssh.new_host_addr_input.read(cx).value().trim().to_string();
        let port_raw = self.ssh.new_host_port_input.read(cx).value().trim().to_string();
        let user = self.ssh.new_host_user_input.read(cx).value().trim().to_string();
        let mut secret_id = self
            .ssh
            .new_host_secret_id_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let direct_secret_val = Zeroizing::new(
            if self.ssh.new_host_auth_method == AuthMethod::VaultKey {
                self.ssh
                    .new_host_private_key_input
                    .read(cx)
                    .value()
                    .to_string()
            } else {
                self.ssh
                    .new_host_secret_value_input
                    .read(cx)
                    .value()
                    .to_string()
            },
        );

        if name.is_empty() || addr.is_empty() {
            self.ssh.host_form_error = Some("请填写主机名称与地址".into());
            return;
        }
        let Some(port) = port_raw.parse::<u16>().ok().filter(|&p| p > 0) else {
            self.ssh.host_form_error = Some("端口必须为 1–65535 之间的有效整数".into());
            return;
        };

        // If the user typed a raw password or private key directly in the masked box, store it in Vault!
        if !direct_secret_val.trim().is_empty() {
            let Ok(mut v) = self.vault.lock() else {
                self.ssh.host_form_error = Some("无法访问保险库".into());
                return;
            };
            let _ = v.check_idle_lock();
            if v.is_locked() {
                let _ = v.try_auto_unlock_with_os_keyring();
            }
            if v.is_locked() {
                self.ssh.host_form_error =
                    Some("保险库处于锁定状态，请先前往「设置 → 保险库」解锁后再保存凭据".into());
                return;
            }
            let label = format!("SSH · {name}");
            let existing_id = (!secret_id.is_empty()).then_some(secret_id.clone());
            match v.put_secret(
                existing_id,
                label,
                SecretScope::Ssh,
                SecretValue::new(direct_secret_val.as_str().to_string()),
            ) {
                Ok(meta) => {
                    secret_id = meta.id;
                    drop(v);
                    self.sync_vault_state();
                }
                Err(e) => {
                    self.ssh.host_form_error = Some(format!("存入保险库失败：{e}"));
                    return;
                }
            }
        }

        let username = if user.is_empty() {
            "root".to_string()
        } else {
            user
        };
        let auth_method = self.ssh.new_host_auth_method;
        let is_4a = self
            .ssh
            .new_host_gateway_id
            .as_deref()
            .and_then(|gid| self.ssh.store.find_gateway(gid))
            .is_some_and(|g| g.kind == GatewayKind::Bastion4a);

        let editing_id = self.ssh.editing_host_id.clone();
        let host_id = editing_id
            .clone()
            .unwrap_or_else(|| format!("host_{}", uuid::Uuid::new_v4().simple()));

        // Build or update AuthProfile whenever credentials or explicit agent/kbd-interactive auth is chosen
        let auth_profile_id = if !secret_id.is_empty()
            || matches!(
                auth_method,
                AuthMethod::SshAgent | AuthMethod::KeyboardInteractive
            ) {
            let ap_id = editing_id
                .as_deref()
                .and_then(|hid| {
                    self.ssh
                        .store
                        .hosts
                        .iter()
                        .find(|h| h.id == hid)
                        .and_then(|h| h.auth_profile_id.clone())
                })
                .unwrap_or_else(|| {
                    format!(
                        "auth_{}",
                        &uuid::Uuid::new_v4().simple().to_string()[..8]
                    )
                });
            let profile = mod_ssh::AuthProfile {
                id: ap_id.clone(),
                name: format!("{name} 凭据"),
                username: username.clone(),
                method: auth_method,
                secret_id: (!secret_id.is_empty()).then_some(secret_id),
                totp_secret_id: None,
            };
            if let Some(existing) = self
                .ssh
                .store
                .auth_profiles
                .iter_mut()
                .find(|a| a.id == ap_id)
            {
                *existing = profile;
            } else {
                self.ssh.store.auth_profiles.push(profile);
            }
            Some(ap_id)
        } else {
            None
        };

        let group_val = if group.is_empty() {
            "default".to_string()
        } else {
            group
        };

        if let Some(eid) = editing_id {
            if let Some(existing) = self.ssh.store.hosts.iter_mut().find(|h| h.id == eid) {
                existing.name = name.clone();
                existing.group = group_val;
                existing.env = self.ssh.new_host_env.clone();
                existing.project_id = self.ssh.new_host_project_id.clone();
                existing.hostname = addr.clone();
                existing.port = port;
                existing.username = username;
                existing.auth_profile_id = auth_profile_id;
                existing.gateway_id = self.ssh.new_host_gateway_id.clone();
                if is_4a {
                    existing.target_ip = Some(addr);
                    existing.enable_monitor = false;
                }
                existing.ai_exclude = self.ssh.new_host_ai_exclude;
            }
            self.ssh.status_msg = format!("已更新主机「{name}」");
        } else {
            let host = HostAsset {
                id: host_id.clone(),
                name: name.clone(),
                group: group_val,
                env: self.ssh.new_host_env.clone(),
                project_id: self.ssh.new_host_project_id.clone(),
                tags: if is_4a {
                    vec!["4a".into()]
                } else {
                    vec!["ssh".into()]
                },
                hostname: addr.clone(),
                port,
                username,
                auth_profile_id,
                gateway_id: self.ssh.new_host_gateway_id.clone(),
                target_ip: if is_4a { Some(addr) } else { None },
                target_account: None,
                highlight_set: Some(if self.ssh.new_host_env == "prod" {
                    "nginx-ops".into()
                } else {
                    "linux-sys".into()
                }),
                auto_log: true,
                enable_monitor: !is_4a,
                identity_file: None,
                ai_exclude: self.ssh.new_host_ai_exclude,
                proxy_jump: None,
            };
            self.ssh.store.hosts.push(host);
            self.ssh.status_msg = format!("已添加主机「{name}」");
        }

        let _ = self.ssh.store.save(&self.ssh.assets_path);
        self.ssh.selected_host_id = Some(host_id);
        self.ssh.close_host_drawer(window, cx);
    }

    /// Launches async AI terminal error diagnosis using `provider_for_role("ssh")` and Vault `RemoteAi` scope.
    /// Enforces BOTH host-level `ai_exclude` and global toggle, checks Vault idle lock, and binds to active `tab_id`.
    pub fn ssh_start_ai_diagnose(&mut self, cx: &mut Context<Self>) {
        if self.ssh.diagnose_busy {
            return;
        }
        if self.ssh.effective_ai_exclude() {
            self.ssh.diagnose_status = if self.ssh.active_host_ai_exclude() {
                "当前主机已启用「不发给 AI」隐私保护，已拦截远程分析".into()
            } else {
                "已开启仅本机模式，禁止向远程 AI 发送终端日志".into()
            };
            cx.notify();
            return;
        }
        let Some(active_tid) = self.ssh.active_tab_id.clone() else {
            self.ssh.diagnose_status = "当前无活跃终端会话".into();
            cx.notify();
            return;
        };
        // Always ensure preview belongs strictly to the active tab (never leak Host A into Host B!).
        if self.ssh.diagnose_tab_id.as_deref() != Some(active_tid.as_str())
            || self.ssh.diagnose_preview.trim().is_empty()
        {
            self.ssh.refresh_diagnose_preview();
        }
        if self.ssh.diagnose_preview.trim().is_empty() {
            self.ssh.diagnose_status = "当前终端暂无输出内容可供诊断".into();
            cx.notify();
            return;
        }

        let Some(profile) = self.provider_for_role("ssh") else {
            self.ssh.diagnose_status = "尚未配置 AI 服务，请先前往「设置 → AI 服务」添加".into();
            cx.notify();
            return;
        };

        let api_key = {
            let Ok(mut v) = self.vault.lock() else {
                self.ssh.diagnose_status = "无法访问保险库".into();
                cx.notify();
                return;
            };
            let _ = v.check_idle_lock();
            if v.is_locked() {
                let _ = v.try_auto_unlock_with_os_keyring();
            }
            match v.get_secret_for_module(&profile.api_key_secret_id, &[PermissionScope::RemoteAi])
            {
                Ok(sec) => sec,
                Err(_)
                    if profile.base_url.contains("127.0.0.1")
                        || profile.base_url.contains("localhost") =>
                {
                    SecretValue::new("ollama-local".to_string())
                }
                Err(e) => {
                    self.ssh.diagnose_status = format!(
                        "读取 AI 密钥失败（请在「设置 → 保险库」添加并解锁）：{e}"
                    );
                    cx.notify();
                    return;
                }
            }
        };

        let related_runbook_titles: Vec<String> = self
            .knowledge
            .all_docs
            .iter()
            .filter(|d| d.kind == KnowledgeKind::Runbook && !d.ai_exclude)
            .map(|d| d.title.clone())
            .take(20)
            .collect();

        let (host_label, env) = self
            .ssh
            .active_tab()
            .map(|t| (t.title.clone(), t.env.clone()))
            .unwrap_or_else(|| ("本机终端".into(), "dev".into()));

        let req = TerminalDiagnoseRequest {
            host_label,
            env,
            terminal_excerpt: self.ssh.diagnose_preview.clone(),
            related_runbook_titles,
            ai_exclude: self.ssh.effective_ai_exclude(),
        };

        self.ssh.diagnose_busy = true;
        self.ssh.diagnose_status = format!(
            "正在使用 {} ({}) 分析脱敏日志...",
            profile.name, profile.chat_model
        );
        cx.notify();

        let net = self.config.network.to_ai_client_config();
        let tx = self.ssh.diagnose_tx.clone();
        let wake = self.wake_notify.clone();

        std::thread::spawn(move || {
            let outcome = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("初始化异步运行时失败：{e}"))
                .and_then(|rt| {
                    rt.block_on(async move {
                        let client =
                            RemoteAiClient::new(&net).map_err(|e| e.to_string())?;
                        diagnose_terminal_error(&client, &profile, &api_key, &req)
                            .await
                            .map_err(|e| e.to_string())
                    })
                });
            let _ = tx.send((active_tid, outcome));
            wake.notify_waiters();
        });
    }

    /// Saves the current AI terminal diagnosis result as a Runbook inside the active Knowledge Space's `runbooks/` folder.
    pub fn ssh_save_diagnose_as_runbook(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(res) = self.ssh.diagnose_result.clone() else {
            self.ssh.diagnose_status = "暂无可保存的诊断结果".into();
            cx.notify();
            return;
        };
        let host_label = self
            .ssh
            .active_tab()
            .map(|t| t.title.clone())
            .unwrap_or_else(|| "本机终端".into());
        let title = if res.summary.trim().is_empty() {
            format!("{host_label} 报错排查手册")
        } else {
            format!("{host_label} — {}", res.summary.trim())
        };
        let notes = format!("**摘要**：{}\n\n**根因分析**：{}", res.summary, res.root_cause);
        let markdown = format_diagnose_as_runbook(
            &host_label,
            &title,
            &res.suggested_commands,
            &notes,
        );

        let runbooks_dir = self.knowledge.active_space().root_dir.join("runbooks");
        if let Err(e) = std::fs::create_dir_all(&runbooks_dir) {
            self.ssh.diagnose_status = format!("创建 runbooks 目录失败：{e}");
            cx.notify();
            return;
        }
        let stem = sanitize_filename(&title);
        let stamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        let file_name = format!("{stem}-{stamp}.md");
        let dest = runbooks_dir.join(&file_name);
        let tmp = runbooks_dir.join(format!(".{file_name}.tmp"));
        if let Err(e) = std::fs::write(&tmp, markdown.as_bytes()).and_then(|()| std::fs::rename(&tmp, &dest))
        {
            self.ssh.diagnose_status = format!("写入知识库 Runbook 失败：{e}");
            cx.notify();
            return;
        }

        self.knowledge.rescan_space(window, cx);
        let msg = format!("已存为知识库 Runbook：runbooks/{file_name}");
        self.ssh.diagnose_status = msg.clone();
        self.ssh.status_msg = msg;
        cx.notify();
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

enum ActiveZmodem {
    Receive(ZmodemSession),
    Send(ZmodemSession),
}

fn parse_tofu_error(sid: &str, host: &HostAsset, err: &str) -> Option<PendingTofuHostKey> {
    if let Some(rest) = err.split("HOST_KEY_UNKNOWN|").nth(1) {
        let mut parts = rest.split('|');
        let host_port = parts.next()?.trim().to_string();
        let observed_fingerprint = parts.next()?.split_whitespace().next()?.trim().to_string();
        return Some(PendingTofuHostKey {
            session_id: sid.to_string(),
            host: host.clone(),
            host_port,
            observed_fingerprint,
            expected_fingerprint: None,
            is_mismatch: false,
        });
    }
    if let Some(rest) = err.split("HOST_KEY_MISMATCH|").nth(1) {
        let mut parts = rest.split('|');
        let host_port = parts.next()?.trim().to_string();
        let expected_fingerprint = parts.next()?.trim().to_string();
        let observed_fingerprint = parts.next()?.split_whitespace().next()?.trim().to_string();
        return Some(PendingTofuHostKey {
            session_id: sid.to_string(),
            host: host.clone(),
            host_port,
            observed_fingerprint,
            expected_fingerprint: Some(expected_fingerprint),
            is_mismatch: true,
        });
    }
    None
}

/// Decodes streaming bytes into UTF-8 text without corrupting multi-byte CJK characters split across TCP packets.
fn decode_utf8_stream(pending: &mut Vec<u8>, chunk: &[u8]) -> String {
    pending.extend_from_slice(chunk);
    let mut out = String::new();
    loop {
        match std::str::from_utf8(pending) {
            Ok(valid) => {
                out.push_str(valid);
                pending.clear();
                break;
            }
            Err(e) => {
                let valid_len = e.valid_up_to();
                if valid_len > 0 {
                    if let Ok(s) = std::str::from_utf8(&pending[..valid_len]) {
                        out.push_str(s);
                    }
                    pending.drain(..valid_len);
                }
                if let Some(invalid_len) = e.error_len() {
                    out.push('\u{FFFD}');
                    pending.drain(..invalid_len);
                } else {
                    // Incomplete multi-byte UTF-8 sequence at tail -> wait for next TCP packet!
                    break;
                }
            }
        }
    }
    out
}

fn push_event(events: &Arc<Mutex<Vec<SshAsyncEvent>>>, ev: SshAsyncEvent, wake: &Arc<Notify>) {
    if let Ok(mut q) = events.lock() {
        q.push(ev);
    }
    wake.notify_waiters();
}

async fn open_dedicated_sftp(
    handle: &Arc<russh::client::Handle<mod_ssh::ssh_client::AtelierSshHandler>>,
) -> Result<SftpRemoteClient, String> {
    let ch = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("打开 SFTP 通道失败：{e}"))?;
    ch.request_subsystem(true, "sftp")
        .await
        .map_err(|e| format!("远端未启用 SFTP（4A 场景可改用 ZMODEM 收发文件）：{e}"))?;
    SftpRemoteClient::from_stream(ch.into_stream())
        .await
        .map_err(|e| format!("初始化 SFTP 会话失败：{e}"))
}

async fn ensure_sftp<'a>(
    handle: &Arc<russh::client::Handle<mod_ssh::ssh_client::AtelierSshHandler>>,
    slot: &'a mut Option<SftpRemoteClient>,
) -> Result<&'a SftpRemoteClient, String> {
    if slot.is_none() {
        let client = open_dedicated_sftp(handle).await?;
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
    // When `prev_cpu` is absent (first probe), capture two `/proc/stat` samples 250ms apart
    // in a single exec so the very first click immediately produces an accurate CPU%!
    let probe_cmd = if prev_cpu.is_none() {
        "head -n 1 /proc/stat; sleep 0.25; echo '===STAT2==='; head -n 1 /proc/stat; echo '===MEM==='; grep -E '^(MemTotal|MemAvailable|MemFree):' /proc/meminfo; echo '===DF==='; df -P /; echo '===NET==='; cat /proc/net/dev"
    } else {
        "head -n 1 /proc/stat; echo '===MEM==='; grep -E '^(MemTotal|MemAvailable|MemFree):' /proc/meminfo; echo '===DF==='; df -P /; echo '===NET==='; cat /proc/net/dev"
    };
    ch.exec(true, probe_cmd).await.map_err(|e| e.to_string())?;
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
    let stat_section = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    let mut parts2 = rest.split("===DF===");
    let mem_part = parts2.next().unwrap_or("");
    let rest2 = parts2.next().unwrap_or("");
    let mut parts3 = rest2.split("===NET===");
    let df_part = parts3.next().unwrap_or("");
    let net_part = parts3.next().unwrap_or("");

    let mut metrics = ServerMetrics::default();
    if let Some((s1_raw, s2_raw)) = stat_section.split_once("===STAT2===") {
        if let (Some(c1), Some(c2)) = (parse_proc_stat_line(s1_raw), parse_proc_stat_line(s2_raw)) {
            metrics.cpu_pct = cpu_usage_pct(c1, c2);
            *prev_cpu = Some(c2);
        }
    } else if let Some(curr) = parse_proc_stat_line(stat_section) {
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

    // Always check Vault idle-lock timeout before reading any SSH or 4A TOTP secrets!
    let mut needs_vault_for_bastion = false;
    let mut required_totp_ids: Vec<String> = Vec::new();
    let mut required_vault_ids: Vec<String> = Vec::new();
    if let Some(ap) = auth_profile
        && let Some(totp_id) = &ap.totp_secret_id
    {
        required_totp_ids.push(totp_id.clone());
    }
    if let Some(gw) = gateway {
        for step in &gw.expect_steps {
            for id in extract_placeholder_ids(&step.send, "totp:") {
                if !required_totp_ids.contains(&id) {
                    required_totp_ids.push(id);
                }
            }
            for id in extract_placeholder_ids(&step.send, "vault:") {
                if !required_vault_ids.contains(&id) {
                    required_vault_ids.push(id);
                }
            }
        }
    }
    if !required_totp_ids.is_empty() || !required_vault_ids.is_empty() {
        needs_vault_for_bastion = true;
    }

    if needs_vault_for_bastion {
        let mut v = vault.lock().map_err(|_| "保险库状态异常".to_string())?;
        let _ = v.check_idle_lock();
        if v.is_locked() {
            let _ = v.try_auto_unlock_with_os_keyring();
        }
        if v.is_locked() {
            return Err(format!(
                "连接「{}」前请先在「设置 → 保险库」解锁以读取 4A 动态口令与凭据",
                host.name
            ));
        }
        for id in required_totp_ids {
            if let Ok(sec) = v.get_secret_for_module(&id, &[PermissionScope::VaultSsh]) {
                ctx.totp_secrets.insert(id, sec.expose().to_string());
            }
        }
        for id in required_vault_ids {
            if let Ok(sec) = v.get_secret_for_module(&id, &[PermissionScope::VaultSsh]) {
                ctx.vault_secrets.insert(id, sec.expose().to_string());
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
                    .ok_or_else(|| "认证配置缺少凭据标识".to_string())?;
                let mut guard = vault.lock().map_err(|_| "保险库状态异常".to_string())?;
                let _ = guard.check_idle_lock();
                if guard.is_locked() {
                    let _ = guard.try_auto_unlock_with_os_keyring();
                }
                if guard.is_locked() {
                    return Err(format!(
                        "连接「{}」前请先在「设置 → 保险库」解锁",
                        host.name
                    ));
                }
                let secret = guard
                    .get_secret_for_module(sec_id, &[PermissionScope::VaultSsh])
                    .map_err(|e| format!("读取终端凭据失败（请确认已存入保险库且作用域为终端）：{e}"))?;
                return Ok((
                    SshAuthSecret::Password(Zeroizing::new(secret.expose().to_string())),
                    ctx,
                ));
            }
            AuthMethod::VaultKey => {
                let sec_id = ap
                    .secret_id
                    .as_deref()
                    .ok_or_else(|| "私钥认证缺少凭据标识".to_string())?;
                let mut guard = vault.lock().map_err(|_| "保险库状态异常".to_string())?;
                let _ = guard.check_idle_lock();
                if guard.is_locked() {
                    let _ = guard.try_auto_unlock_with_os_keyring();
                }
                if guard.is_locked() {
                    return Err(format!(
                        "连接「{}」前请先在「设置 → 保险库」解锁以读取私钥",
                        host.name
                    ));
                }
                let secret = guard
                    .get_secret_for_module(sec_id, &[PermissionScope::VaultSsh])
                    .map_err(|e| format!("读取私钥失败：{e}"))?;
                return Ok((
                    SshAuthSecret::PrivateKey {
                        pem: Zeroizing::new(secret.expose().to_string()),
                        passphrase: None,
                    },
                    ctx,
                ));
            }
            AuthMethod::SshAgent => {
                return Ok((SshAuthSecret::SshAgent, ctx));
            }
            AuthMethod::KeyboardInteractive => {
                let pw = if let Some(sec_id) = ap.secret_id.as_deref() {
                    let mut guard = vault.lock().map_err(|_| "保险库状态异常".to_string())?;
                    let _ = guard.check_idle_lock();
                    if guard.is_locked() {
                        let _ = guard.try_auto_unlock_with_os_keyring();
                    }
                    guard
                        .get_secret_for_module(sec_id, &[PermissionScope::VaultSsh])
                        .ok()
                        .map(|s| Zeroizing::new(s.expose().to_string()))
                } else {
                    None
                };
                return Ok((SshAuthSecret::KeyboardInteractive { password: pw }, ctx));
            }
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
        "连接「{}」缺少可用凭据：请编辑主机选择认证方式或存入保险库",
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

#[cfg(test)]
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

fn read_local_dir(dir: &Path, show_hidden: bool) -> Vec<LocalFsEntry> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !show_hidden && name.starts_with('.') {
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

fn highlight_color_for_theme(color: HighlightColor, pal: &AtelierPalette) -> Hsla {
    match color {
        HighlightColor::Red => pal.ansi_red,
        HighlightColor::Amber => pal.ansi_yellow,
        HighlightColor::Green => pal.ansi_green,
        HighlightColor::Cyan => pal.ansi_cyan,
        HighlightColor::Purple => pal.ansi_magenta,
        HighlightColor::Blue => pal.ansi_blue,
    }
}

fn term_color_for_theme(color: TermColor, has_bg: bool, pal: &AtelierPalette) -> Option<Hsla> {
    match color {
        TermColor::Default => None,
        TermColor::Black => {
            if has_bg {
                // Keep black text crisp on colored ANSI backgrounds (e.g. Powerline `\x1b[44m\x1b[30m`).
                Some(rgb(0x161615).into())
            } else {
                Some(pal.text_3)
            }
        }
        TermColor::BrightBlack => Some(pal.text_3),
        TermColor::Red | TermColor::BrightRed => Some(pal.ansi_red),
        TermColor::Green | TermColor::BrightGreen => Some(pal.ansi_green),
        TermColor::Yellow | TermColor::BrightYellow => Some(pal.ansi_yellow),
        TermColor::Blue | TermColor::BrightBlue => Some(pal.ansi_blue),
        TermColor::Magenta | TermColor::BrightMagenta => Some(pal.ansi_magenta),
        TermColor::Cyan | TermColor::BrightCyan => Some(pal.ansi_cyan),
        TermColor::White | TermColor::BrightWhite => Some(if has_bg {
            rgb(0xFDFCFA).into()
        } else {
            pal.text_1
        }),
        TermColor::Rgb(r, g, b) => Some(Hsla::from(Rgba {
            r: f32::from(r) / 255.0,
            g: f32::from(g) / 255.0,
            b: f32::from(b) / 255.0,
            a: 1.0,
        })),
    }
}

fn term_bg_color_for_theme(color: TermColor, pal: &AtelierPalette) -> Option<Hsla> {
    match color {
        TermColor::Default => None,
        TermColor::Black => Some(pal.bg_0),
        TermColor::BrightBlack => Some(pal.bg_3),
        TermColor::Red | TermColor::BrightRed => Some(pal.ansi_red),
        TermColor::Green | TermColor::BrightGreen => Some(pal.ansi_green),
        TermColor::Yellow | TermColor::BrightYellow => Some(pal.ansi_yellow),
        TermColor::Blue | TermColor::BrightBlue => Some(pal.ansi_blue),
        TermColor::Magenta | TermColor::BrightMagenta => Some(pal.ansi_magenta),
        TermColor::Cyan | TermColor::BrightCyan => Some(pal.ansi_cyan),
        TermColor::White | TermColor::BrightWhite => Some(pal.text_1),
        TermColor::Rgb(r, g, b) => Some(Hsla::from(Rgba {
            r: f32::from(r) / 255.0,
            g: f32::from(g) / 255.0,
            b: f32::from(b) / 255.0,
            a: 1.0,
        })),
    }
}

fn xterm_modifier_param(mods: &Modifiers) -> Option<u8> {
    let mut code = 1u8;
    if mods.shift {
        code += 1;
    }
    if mods.alt {
        code += 2;
    }
    if mods.control {
        code += 4;
    }
    (code > 1).then_some(code)
}

/// Converts a GPUI `Keystroke` into an xterm-256color escape sequence / control byte (normal cursor mode).
#[cfg(test)]
pub fn keystroke_to_pty_sequence(ks: &Keystroke) -> Option<String> {
    keystroke_to_pty_sequence_with_mode(ks, false)
}

/// Converts a GPUI `Keystroke` into an xterm-256color escape sequence / control byte,
/// honoring DECCKM (`app_cursor`) and xterm modifier encodings (`Ctrl`/`Alt`/`Shift`).
pub fn keystroke_to_pty_sequence_with_mode(ks: &Keystroke, app_cursor: bool) -> Option<String> {
    let mod_param = xterm_modifier_param(&ks.modifiers);

    // Cursor / navigation / function keys (handled before generic control/alt fallbacks so
    // Ctrl+Arrows, Alt+Arrows, Alt+Backspace, and DECCKM AppCursor work accurately).
    match ks.key.as_str() {
        "up" | "down" | "right" | "left" | "home" | "end" => {
            let final_ch = match ks.key.as_str() {
                "up" => 'A',
                "down" => 'B',
                "right" => 'C',
                "left" => 'D',
                "home" => 'H',
                _ => 'F',
            };
            if let Some(m) = mod_param {
                return Some(format!("\x1b[1;{m}{final_ch}"));
            }
            return Some(if app_cursor {
                format!("\x1bO{final_ch}")
            } else {
                format!("\x1b[{final_ch}")
            });
        }
        "insert" | "delete" | "pageup" | "pagedown" => {
            let num = match ks.key.as_str() {
                "insert" => 2,
                "delete" => 3,
                "pageup" => 5,
                _ => 6,
            };
            return Some(if let Some(m) = mod_param {
                format!("\x1b[{num};{m}~")
            } else {
                format!("\x1b[{num}~")
            });
        }
        "f1" | "f2" | "f3" | "f4" => {
            let ch = match ks.key.as_str() {
                "f1" => 'P',
                "f2" => 'Q',
                "f3" => 'R',
                _ => 'S',
            };
            return Some(if let Some(m) = mod_param {
                format!("\x1b[1;{m}{ch}")
            } else {
                format!("\x1bO{ch}")
            });
        }
        "f5" | "f6" | "f7" | "f8" | "f9" | "f10" | "f11" | "f12" => {
            let num = match ks.key.as_str() {
                "f5" => 15,
                "f6" => 17,
                "f7" => 18,
                "f8" => 19,
                "f9" => 20,
                "f10" => 21,
                "f11" => 23,
                _ => 24,
            };
            return Some(if let Some(m) = mod_param {
                format!("\x1b[{num};{m}~")
            } else {
                format!("\x1b[{num}~")
            });
        }
        "enter" => return Some(if ks.modifiers.alt { "\x1b\r" } else { "\r" }.into()),
        "backspace" => {
            return Some(if ks.modifiers.alt {
                "\x1b\x7f"
            } else if ks.modifiers.control {
                "\x08"
            } else {
                "\x7f"
            }
            .into());
        }
        "tab" => return Some(if ks.modifiers.shift { "\x1b[Z" } else { "\t" }.into()),
        "escape" => return Some("\x1b".into()),
        "space" => {
            if ks.modifiers.control {
                return Some("\x00".into());
            }
            if ks.modifiers.alt {
                return Some("\x1b ".into());
            }
            return Some(" ".into());
        }
        _ => {}
    }

    if ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform {
        let key_lower = ks.key.to_ascii_lowercase();
        if key_lower.len() == 1 {
            let b = key_lower.as_bytes()[0];
            if b.is_ascii_lowercase() {
                let ctrl = b - b'a' + 1;
                return Some((ctrl as char).to_string());
            }
        }
        return match key_lower.as_str() {
            "[" | "escape" => Some("\x1b".into()),
            "\\" => Some("\x1c".into()),
            "]" => Some("\x1d".into()),
            "6" | "^" => Some("\x1e".into()),
            "-" | "_" | "/" => Some("\x1f".into()),
            "2" | "space" | " " | "@" => Some("\x00".into()),
            _ => None,
        };
    }

    if ks.modifiers.alt && !ks.modifiers.control && !ks.modifiers.platform {
        // On macOS, Option+b/f/d produces `∫`/`ƒ`/`∂` in `key_char`; prefer the ASCII base key
        // so standard Meta readline/zsh word editing (`\x1bb`, `\x1bf`, `\x1bd`) works cleanly.
        if ks.key.len() == 1 && ks.key.is_ascii() {
            let b = ks.key.as_bytes()[0];
            let ch = if ks.modifiers.shift && b.is_ascii_lowercase() {
                (b as char).to_ascii_uppercase()
            } else {
                b as char
            };
            return Some(format!("\x1b{ch}"));
        }
        if let Some(ch) = &ks.key_char
            && !ch.is_empty()
        {
            return Some(format!("\x1b{ch}"));
        }
        return None;
    }

    if let Some(ch) = &ks.key_char
        && !ch.is_empty()
        && !ks.modifiers.control
        && !ks.modifiers.platform
    {
        return Some(ch.clone());
    }
    None
}

/// Approximate terminal visual cell width for accurate cursor placement on CJK/ASCII lines.
fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE19).contains(&cp)
        || (0xFE30..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x20000..=0x3FFFD).contains(&cp)
    {
        2
    } else {
        1
    }
}

/// Splits a line at visual terminal column `target_col` into `(prefix, char_under_cursor, suffix, pad_spaces)`.
fn split_line_at_visual_col(line: &str, target_col: usize) -> (String, Option<String>, String, usize) {
    let mut col = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        let w = char_display_width(ch);
        if col >= target_col {
            let next_byte = byte_idx + ch.len_utf8();
            return (
                line[..byte_idx].to_string(),
                Some(ch.to_string()),
                line[next_byte..].to_string(),
                0,
            );
        }
        if col + w > target_col {
            let next_byte = byte_idx + ch.len_utf8();
            return (
                line[..byte_idx].to_string(),
                Some(ch.to_string()),
                line[next_byte..].to_string(),
                0,
            );
        }
        col += w;
    }
    (line.to_string(), None, String::new(), target_col.saturating_sub(col))
}

/// Slices `TermSpan` entries covering `range` (in UTF-8 byte offsets of the full line)
/// so the cursor row preserves ANSI colors on both prefix and suffix segments.
fn slice_term_spans(spans: &[TermSpan], range: std::ops::Range<usize>) -> Vec<TermSpan> {
    if range.start >= range.end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    for sp in spans {
        let sp_start = offset;
        let sp_end = offset + sp.text.len();
        offset = sp_end;
        if sp_end <= range.start {
            continue;
        }
        if sp_start >= range.end {
            break;
        }
        let local_start = range.start.saturating_sub(sp_start);
        let local_end = (range.end - sp_start).min(sp.text.len());
        if local_start < local_end
            && sp.text.is_char_boundary(local_start)
            && sp.text.is_char_boundary(local_end)
        {
            out.push(TermSpan {
                text: sp.text[local_start..local_end].to_string(),
                fg: sp.fg,
                bg: sp.bg,
                bold: sp.bold,
                dim: sp.dim,
                inverse: sp.inverse,
                underline: sp.underline,
            });
        }
    }
    out
}

/// Builds GPUI `StyledText` highlight runs by combining native ANSI `TermSpan` colors with optional regex `HighlightSet`.
fn build_combined_terminal_runs(
    line: &str,
    ansi_spans: Option<&[TermSpan]>,
    set: Option<&HighlightSet>,
    pal: &AtelierPalette,
) -> Vec<(std::ops::Range<usize>, HighlightStyle)> {
    let mut runs: Vec<(std::ops::Range<usize>, HighlightStyle)> = Vec::new();
    if let Some(spans) = ansi_spans {
        let mut offset = 0usize;
        for sp in spans {
            let end = (offset + sp.text.len()).min(line.len());
            let has_style = sp.fg != TermColor::Default
                || sp.bg != TermColor::Default
                || sp.bold
                || sp.dim
                || sp.inverse
                || sp.underline;
            if end > offset
                && line.is_char_boundary(offset)
                && line.is_char_boundary(end)
                && has_style
            {
                let (fg_color, bg_color) = if sp.inverse {
                    (
                        Some(term_bg_color_for_theme(sp.bg, pal).unwrap_or(pal.term_bg)),
                        Some(term_color_for_theme(sp.fg, false, pal).unwrap_or(pal.text_1)),
                    )
                } else {
                    let bg = term_bg_color_for_theme(sp.bg, pal);
                    let fg = term_color_for_theme(sp.fg, bg.is_some(), pal);
                    (fg, bg)
                };
                runs.push((
                    offset..end,
                    HighlightStyle {
                        color: fg_color,
                        background_color: bg_color,
                        font_weight: sp.bold.then_some(FontWeight::MEDIUM),
                        underline: sp.underline.then_some(UnderlineStyle {
                            thickness: px(1.0),
                            color: fg_color,
                            wavy: false,
                        }),
                        fade_out: sp.dim.then_some(0.45),
                        ..Default::default()
                    },
                ));
            }
            offset = end;
        }
    }
    if let Some(hset) = set {
        for span in apply_highlight_set(hset, line) {
            if span.end <= line.len()
                && span.start < span.end
                && line.is_char_boundary(span.start)
                && line.is_char_boundary(span.end)
            {
                // Avoid overlapping an existing ANSI color span; only color unstyled runs or add non-overlapping spans.
                let overlaps = runs
                    .iter()
                    .any(|(r, _)| r.start < span.end && span.start < r.end);
                if !overlaps {
                    runs.push((
                        span.start..span.end,
                        HighlightStyle {
                            color: Some(highlight_color_for_theme(span.color, pal)),
                            font_weight: span.bold.then_some(FontWeight::MEDIUM),
                            ..Default::default()
                        },
                    ));
                }
            }
        }
    }
    runs.sort_by_key(|(r, _)| (r.start, r.end));
    runs
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn is_prod_env(env: &str) -> bool {
    env.eq_ignore_ascii_case("prod") || env.eq_ignore_ascii_case("production")
}

fn join_remote_path(dir: &str, name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.starts_with('/') {
        return trimmed.to_string();
    }
    let clean_dir = dir.trim();
    if clean_dir.is_empty() || clean_dir == "/" {
        format!("/{trimmed}")
    } else if clean_dir.ends_with('/') {
        format!("{clean_dir}{trimmed}")
    } else {
        format!("{clean_dir}/{trimmed}")
    }
}

fn parent_remote_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".into(),
        Some(idx) => trimmed[..idx].to_string(),
    }
}

fn zmodem_state_label(state: ZmodemState) -> &'static str {
    match state {
        ZmodemState::Idle => "待命",
        ZmodemState::ReceivingInit => "已就绪，等待文件头",
        ZmodemState::ReceivingFile => "接收文件元信息",
        ZmodemState::ReceivingData => "接收数据流",
        ZmodemState::SendingInit => "准备发送",
        ZmodemState::SendingFile => "发送文件头",
        ZmodemState::SendingData => "发送数据流",
        ZmodemState::Completed => "传输完成",
        ZmodemState::Aborted => "已中止",
    }
}

fn trim_trailing_blank_lines(lines: &[String]) -> &[String] {
    let end = lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .map(|i| i + 1)
        .unwrap_or(0);
    &lines[..end]
}

#[cfg(test)]
/// Detects lines that scrolled off the top between two consecutive terminal screen snapshots.
pub fn extract_scrolled_off_lines(prev: &[String], curr: &[String]) -> Vec<String> {
    let p = trim_trailing_blank_lines(prev);
    let c = trim_trailing_blank_lines(curr);
    let n = p.len();
    let m = c.len();
    if n == 0 || p == c {
        return Vec::new();
    }
    // Pure append without scrolling off top
    if m >= n && c[..n] == p[..] {
        return Vec::new();
    }
    if n >= 1 && m >= n && c[..n - 1] == p[..n - 1] && c[n - 1].starts_with(&p[n - 1]) {
        return Vec::new();
    }
    // Exact overlap match (shifted up by `k` lines)
    for k in 1..n {
        let suffix_len = n - k;
        if m >= suffix_len && p[k..] == c[..suffix_len] {
            return p[..k].to_vec();
        }
    }
    // Overlap match when the previous bottom prompt line was extended before scrolling
    for k in 1..n {
        let suffix_len = n - k;
        if suffix_len >= 2
            && m >= suffix_len
            && p[k..n - 1] == c[..suffix_len - 1]
            && c[suffix_len - 1].starts_with(&p[n - 1])
        {
            return p[..k].to_vec();
        }
    }
    // Screen cleared (`clear` / Ctrl+L): archive previous visible content into scrollback
    if n >= 3 && m + 2 < n {
        return p.to_vec();
    }
    Vec::new()
}

// `extract_scrolled_off_lines` is retained as a tested utility; live panes read native
// scrollback directly from `alacritty_terminal` via `snapshot_with_history`.

/// Case-insensitive substring search returning matching 0-based line indices across terminal lines.
pub fn find_terminal_matching_lines(lines: &[String], query: &str) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.to_lowercase().contains(&q))
        .map(|(idx, _)| idx)
        .collect()
}

/// Computes `scroll_offset` (0 = pinned to bottom) so that `target_line` is centered in the viewport.
pub fn scroll_offset_for_line(
    total_lines: usize,
    viewport_rows: usize,
    max_offset: usize,
    target_line: usize,
) -> usize {
    if total_lines == 0 || max_offset == 0 {
        return 0;
    }
    let rows = viewport_rows.max(1).min(total_lines);
    let desired_end = target_line
        .saturating_add(rows / 2)
        .saturating_add(1)
        .min(total_lines)
        .max(rows);
    total_lines.saturating_sub(desired_end).min(max_offset)
}

/// Joins non-trailing-empty terminal output lines into plain text for clipboard copying.
pub fn collect_terminal_output_text(lines: &[String]) -> String {
    trim_trailing_blank_lines(lines).join("\n")
}

/// Captures up to `max_lines` from the tail of terminal lines (ignoring trailing blank screen rows)
/// and runs `mod_ssh::sanitize_terminal_excerpt` so secrets are masked before preview or AI upload.
pub fn capture_sanitized_terminal_tail(lines: &[String], max_lines: usize) -> String {
    if max_lines == 0 {
        return String::new();
    }
    let trimmed = trim_trailing_blank_lines(lines);
    if trimmed.is_empty() {
        return String::new();
    }
    let start = trimmed.len().saturating_sub(max_lines);
    let raw = trimmed[start..].join("\n");
    sanitize_terminal_excerpt(&raw)
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSegment {
    pub text: String,
    pub color: Option<HighlightColor>,
    pub bold: bool,
}

#[cfg(test)]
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

// ============================================================================
// Rendering (Atelier v3: unified 248px sidebar + quiet terminal + brass pencil draft)
// ============================================================================

/// Renders the SSH host list inside the unified 248px left sidebar (`docs/design/src/sides.mjs`).
pub fn render_ssh_sidebar(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    let filter = ssh.asset_filter_input.read(cx).value().to_lowercase();
    let filter_box = sidebar_filter_box(&ssh.asset_filter_input, pal);

    let mut list = v_flex().w_full().px(px(8.0)).pb(px(12.0)).gap(px(2.0));

    if app.active_project_id.is_some() {
        list = list.child(
            sidebar_project_filter_row("ssh-proj-active-row", app.active_project_label(), pal)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_active_project(None);
                    cx.notify();
                })),
        );
    }

    let mut is_first_group = true;

    // 1. 堡垒机 / 网关 group (interactive: clicking opens Gateway configuration drawer!)
    list = list.child(sidebar_group("堡垒机与网关", None, is_first_group, pal));
    is_first_group = false;
    for (i, gw) in ssh.store.gateways.iter().enumerate() {
        let gwid = gw.id.clone();
        let active = ssh.gateway_drawer_id.as_deref() == Some(gw.id.as_str());
        list = list.child(
            sidebar_row2(
                ("ssh-gw", i),
                RowLeading::Icon(Icon::Shield),
                gw.name.clone(),
                format!("{}:{}", gw.hostname, gw.port),
                true,
                Some(SharedString::from(format!("{} 步", gw.expect_steps.len()))),
                active,
                pal,
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                this.navigate_to(crate::app::MainSection::SshSlot, cx);
                this.ssh
                    .open_gateway_drawer(Some(gwid.clone()), window, cx);
                cx.notify();
            })),
        );
    }
    list = list.child(
        sidebar_row(
            "ssh-gw-add-new",
            Some(Icon::Plus),
            "新建堡垒机网关",
            None,
            ssh.gateway_drawer_id.as_deref() == Some("__new__"),
            pal,
        )
        .on_click(cx.listener(|this, _, window, cx| {
            this.navigate_to(crate::app::MainSection::SshSlot, cx);
            this.ssh.open_gateway_drawer(None, window, cx);
            cx.notify();
        })),
    );

    // 2. Grouped remote hosts
    let active_proj = app.active_project_id.as_deref();
    let mut grouped: BTreeMap<String, Vec<&HostAsset>> = BTreeMap::new();
    for h in &ssh.store.hosts {
        if !project_matches(h.project_id.as_deref(), active_proj) {
            continue;
        }
        let matched = filter.is_empty()
            || h.name.to_lowercase().contains(&filter)
            || h.hostname.to_lowercase().contains(&filter)
            || h.group.to_lowercase().contains(&filter)
            || h.project_id
                .as_deref()
                .is_some_and(|p| p.to_lowercase().contains(&filter))
            || h.tags.iter().any(|t| t.to_lowercase().contains(&filter));
        if matched {
            grouped.entry(h.group.clone()).or_default().push(h);
        }
    }

    if grouped.is_empty() && (active_proj.is_some() || !filter.is_empty()) {
        list = list.child(
            v_flex()
                .flex_none()
                .px(px(8.0))
                .py(px(10.0))
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(if active_proj.is_some() && filter.is_empty() {
                            "当前项目下暂无主机"
                        } else {
                            "没有匹配的主机"
                        }),
                )
                .when(active_proj.is_some(), |el| {
                    el.child(
                        v3_btn(
                            "ssh-proj-show-all",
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
    }

    for (group_name, hosts) in grouped {
        let has_prod = hosts.iter().any(|h| is_prod_env(&h.env));
        let has_staging = hosts.iter().any(|h| {
            matches!(
                h.env.to_ascii_lowercase().as_str(),
                "staging" | "stage" | "uat"
            )
        });
        let grp_env = if has_prod {
            Some("prod")
        } else if has_staging {
            Some("staging")
        } else {
            None
        };
        list = list.child(sidebar_group(group_name, grp_env, is_first_group, pal));
        is_first_group = false;

        for h in hosts {
            let hid = h.id.clone();
            let hid_edit = h.id.clone();
            // Match live session strictly by `host_id` (falling back to title only for legacy tabs).
            let live_tab_id = ssh
                .tabs
                .iter()
                .find(|t| {
                    t.is_alive()
                        && (t.host_id.as_deref() == Some(h.id.as_str())
                            || (t.host_id.is_none() && t.title == h.name))
                })
                .map(|t| t.id.clone());
            let is_live = live_tab_id.is_some();
            let active = live_tab_id
                .as_deref()
                .is_some_and(|tid| ssh.active_tab_id.as_deref() == Some(tid))
                || (ssh.active_tab_id.is_none()
                    && ssh.selected_host_id.as_deref() == Some(h.id.as_str()));
            let via = if h.gateway_id.is_some() {
                "4A"
            } else if h.proxy_jump.is_some() {
                "跳板"
            } else {
                "直连"
            };
            let hid_new_tab = h.id.clone();
            let hid_split = h.id.clone();
            let hid_ctx_edit = h.id.clone();
            let hid_ctx_del = h.id.clone();
            let hid_ctx_conn = h.id.clone();
            let live_tab_ctx = live_tab_id.clone();
            let host_row_grp: SharedString = format!("ssh-h-grp-{}", h.id).into();
            let app_weak_sb = cx.entity().downgrade();

            let row_inner = h_flex()
                .group(host_row_grp.clone())
                .w_full()
                .items_center()
                .gap(px(2.0))
                .child(
                    div().flex_1().min_w_0().child(
                        sidebar_row2(
                            SharedString::from(format!("ssh-h-{}", h.id)),
                            RowLeading::Dot(is_live),
                            h.name.clone(),
                            format!("{}@{}", h.username, h.hostname),
                            true,
                            Some(SharedString::from(via)),
                            active,
                            pal,
                        )
                        .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                            // Ignore rapid double/triple-click bursts so a muscle-memory double-click
                            // never spawns multiple concurrent connections to the same host.
                            if ev.click_count() > 1 {
                                return;
                            }
                            this.open_ssh_host(&hid, cx);
                            window.focus(&this.ssh.canvas_focus);
                        })),
                    ),
                )
                .child(
                    icon_btn_tip(
                        SharedString::from(format!("ssh-h-edit-{}", h.id)),
                        Icon::Pencil,
                        ssh.editing_host_id.as_deref() == Some(h.id.as_str()),
                        "编辑主机",
                        None,
                        pal,
                    )
                    .when(
                        ssh.editing_host_id.as_deref() != Some(h.id.as_str()),
                        |el| el.opacity(0.0).group_hover(host_row_grp, |s| s.opacity(1.0)),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.navigate_to(crate::app::MainSection::SshSlot, cx);
                        this.ssh.open_edit_host_drawer(&hid_edit, window, cx);
                        cx.notify();
                    })),
                );
            let row = ui::with_context_menu(
                SharedString::from(format!("ssh-h-ctx-{}", h.id)),
                row_inner,
                move |menu, _window, _cx| {
                    let w1 = app_weak_sb.clone();
                    let w2 = app_weak_sb.clone();
                    let w3 = app_weak_sb.clone();
                    let w4 = app_weak_sb.clone();
                    let w5 = app_weak_sb.clone();
                    let h1 = hid_ctx_conn.clone();
                    let h2 = hid_new_tab.clone();
                    let h3 = hid_ctx_edit.clone();
                    let h4 = hid_split.clone();
                    let h5 = hid_ctx_del.clone();
                    let primary_lbl = if live_tab_ctx.is_some() {
                        "切换到已连接终端"
                    } else {
                        "连接终端"
                    };
                    menu.item(PopupMenuItem::new(primary_lbl).on_click(move |_, window, cx| {
                        let _ = w1.update(cx, |this, cx| {
                            this.open_ssh_host(&h1, cx);
                            window.focus(&this.ssh.canvas_focus);
                        });
                    }))
                    .item(PopupMenuItem::new("新建独立会话标签").on_click(
                        move |_, window, cx| {
                            let _ = w2.update(cx, |this, cx| {
                                let vault = this.vault.clone();
                                let wake = this.wake_notify.clone();
                                this.ssh.selected_host_id = Some(h2.clone());
                                this.ssh.connect_host_by_id(&h2, vault, wake);
                                this.navigate_to(crate::app::MainSection::SshSlot, cx);
                                window.focus(&this.ssh.canvas_focus);
                            });
                        },
                    ))
                    .item(PopupMenuItem::new("在分屏中并排打开").on_click(
                        move |_, window, cx| {
                            let _ = w4.update(cx, |this, cx| {
                                this.open_ssh_host(&h4, cx);
                                this.config.window_layout.split_right = "ssh".into();
                                if this.config.window_layout.split_left.eq_ignore_ascii_case("ssh")
                                {
                                    this.config.window_layout.split_left = "runbook".into();
                                }
                                this.navigate_to(crate::app::MainSection::Split, cx);
                                window.focus(&this.ssh.canvas_focus);
                            });
                        },
                    ))
                    .separator()
                    .item(PopupMenuItem::new("编辑主机配置").on_click(move |_, window, cx| {
                        let _ = w3.update(cx, |this, cx| {
                            this.navigate_to(crate::app::MainSection::SshSlot, cx);
                            this.ssh.open_edit_host_drawer(&h3, window, cx);
                            cx.notify();
                        });
                    }))
                    .item(PopupMenuItem::new("删除主机...").on_click(move |_, window, cx| {
                        let _ = w5.update(cx, |this, cx| {
                            this.navigate_to(crate::app::MainSection::SshSlot, cx);
                            this.ssh.open_edit_host_drawer(&h5, window, cx);
                            this.ssh.confirm_delete_host_id = Some(h5.clone());
                            cx.notify();
                        });
                    }))
                },
            );
            list = list.child(row);
        }
    }

    // 3. 本机与会话 group
    list = list.child(sidebar_group("本机", None, is_first_group, pal));
    let local_tabs: Vec<_> = ssh
        .tabs
        .iter()
        .filter(|t| !t.is_remote())
        .map(|t| (t.id.clone(), t.title.clone(), t.is_alive()))
        .collect();
    if local_tabs.is_empty() {
        list = list.child(
            sidebar_row2(
                "ssh-local-spawn-row",
                RowLeading::Dot(false),
                "本机终端",
                "点击打开本机终端",
                false,
                Some(SharedString::from("本机")),
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.ssh.spawn_local_terminal();
                this.navigate_to(crate::app::MainSection::SshSlot, cx);
                window.focus(&this.ssh.canvas_focus);
            })),
        );
    } else {
        for (tid, title, alive) in local_tabs {
            let active = ssh.active_tab_id.as_deref() == Some(tid.as_str());
            let tid_cl = tid.clone();
            list = list.child(
                sidebar_row2(
                    SharedString::from(format!("ssh-lt-{tid}")),
                    RowLeading::Dot(alive),
                    title,
                    if alive { "本机终端" } else { "已退出" },
                    false,
                    Some(SharedString::from("本机")),
                    active,
                    pal,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.ssh.select_tab(tid_cl.clone());
                    this.navigate_to(crate::app::MainSection::SshSlot, cx);
                    window.focus(&this.ssh.canvas_focus);
                })),
            );
        }
    }

    v_flex()
        .size_full()
        .overflow_hidden()
        .child(filter_box)
        .child(
            div()
                .id("ssh-sidebar-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(list),
        )
        .into_any_element()
}

/// Renders the main SSH Terminal view (`docs/design/src/pages/ssh.mjs`).
pub fn render_ssh(
    app: &AtelierApp,
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    let active_tab = ssh.active_tab();
    let live = active_tab.is_some_and(|t| t.is_alive());
    let title = active_tab
        .map(|t| t.title.clone())
        .unwrap_or_else(|| "终端".into());
    let env_str = active_tab.map(|t| t.env.as_str()).unwrap_or("dev");
    let addr = active_tab
        .and_then(|t| {
            t.host_id
                .as_deref()
                .and_then(|hid| ssh.store.hosts.iter().find(|h| h.id == hid))
                .or(t.host_snapshot.as_ref())
                .map(|h| format!("{}@{}", h.username, h.hostname))
        })
        .unwrap_or_else(|| "本机终端".into());

    let bc_enabled = ssh.broadcast.is_enabled();
    let bc_plan = ssh.broadcast.plan_dispatch();
    let sftp_open = ssh.sftp_mode != SftpViewMode::Hidden;
    let font_size = app.config.terminal_font_size.clamp(11, 18);
    let has_multi_tabs = ssh.tabs.len() > 1;
    let active_tab_id_opt = active_tab.map(|t| t.id.clone());
    let single_tab_confirming = active_tab_id_opt.as_deref().is_some()
        && ssh.confirm_close_tab_id.as_deref() == active_tab_id_opt.as_deref();

    // 44px Toolbar
    let identity = h_flex()
        .when(!has_multi_tabs, |el| el.flex_1())
        .when(has_multi_tabs, |el| el.flex_none().max_w(px(220.0)))
        .min_w_0()
        .overflow_hidden()
        .gap(px(8.0))
        .items_center()
        .child(status_dot(live, pal))
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.text_1)
                .child(title),
        )
        .when_some(env_badge(env_str, pal), |el, b| el.child(b))
        .when(!has_multi_tabs, |el| {
            el.child(
                div()
                    .min_w_0()
                    .max_w(px(180.0))
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .truncate()
                    .child(addr),
            )
            .when_some(active_tab_id_opt.clone(), |el, tid| {
                if single_tab_confirming {
                    let tid_ok = tid.clone();
                    el.child(
                        v3_btn("ssh-single-close-ok", "确认关闭", None, BtnKind::Danger, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ssh.request_close_tab(&tid_ok);
                                cx.notify();
                            })),
                    )
                    .child(
                        icon_btn_tip("ssh-single-close-no", Icon::X, false, "取消关闭", None, pal).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.ssh.confirm_close_tab_id = None;
                                cx.notify();
                            },
                        )),
                    )
                } else {
                    el.child(
                        icon_btn_tip("ssh-single-close", Icon::X, false, "关闭当前终端会话", None, pal).on_click(cx.listener(
                            move |this, _, _, cx| {
                                this.ssh.request_close_tab(&tid);
                                cx.notify();
                            },
                        )),
                    )
                }
            })
        });

    let mut top_bar = toolbar(pal).gap(px(6.0)).child(identity);

    // Bounded horizontally scrollable session switcher pills with close `×` & two-step prod close guard
    if has_multi_tabs {
        let mut sess_row = h_flex()
            .id("ssh-sess-scroll")
            .flex_1()
            .min_w_0()
            .overflow_x_scroll()
            .gap(px(4.0))
            .items_center();
        for t in &ssh.tabs {
            let tid = t.id.clone();
            let tid_close = t.id.clone();
            let active = ssh.active_tab_id.as_deref() == Some(t.id.as_str());
            let is_prod = is_prod_env(&t.env);
            let confirming_close = ssh.confirm_close_tab_id.as_deref() == Some(t.id.as_str());
            let mut lbl = t.title.clone();
            if bc_enabled && t.muted {
                lbl.push_str(" · 静默");
            }
            let hover_bg = if active { pal.raise_2 } else { pal.raise };
            let pill = h_flex()
                .id(SharedString::from(format!("ssh-st-{tid}")))
                .flex_none()
                .h(dim::BTN_H)
                .pl(px(8.0))
                .pr(px(4.0))
                .gap(px(6.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .bg(if confirming_close {
                    pal.danger_tint
                } else if active {
                    pal.raise_2
                } else {
                    Hsla::transparent_black()
                })
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(if active { pal.text_1 } else { pal.text_2 })
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.ssh.select_tab(tid.clone());
                    window.focus(&this.ssh.canvas_focus);
                    cx.notify();
                }))
                .when(is_prod, |el| el.child(prod_tick(pal)))
                .child(div().whitespace_nowrap().child(lbl))
                .child(if confirming_close {
                    v3_btn(
                        SharedString::from(format!("ssh-st-x-ok-{tid_close}")),
                        "确认",
                        None,
                        BtnKind::Danger,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.ssh.request_close_tab(&tid_close);
                        cx.notify();
                    }))
                    .into_any_element()
                } else {
                    div()
                        .id(SharedString::from(format!("ssh-st-x-{tid_close}")))
                        .flex_none()
                        .w(px(18.0))
                        .h(px(18.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(4.0))
                        .hover({
                            let bg = pal.raise_2;
                            move |s| s.bg(bg)
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.ssh.request_close_tab(&tid_close);
                            cx.notify();
                        }))
                        .child(icon_14(Icon::X, pal.text_3))
                        .into_any_element()
                });
            sess_row = sess_row.child(pill);
        }
        top_bar = top_bar.child(sess_row);
    }

    let find_kbd = if cfg!(target_os = "macos") {
        "⌘F"
    } else {
        "⌃⇧F"
    };
    top_bar = top_bar
        .child(
            icon_btn_tip(
                "ssh-tb-new-local",
                Icon::Plus,
                false,
                "新建本机终端会话",
                None,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.ssh.spawn_local_terminal();
                window.focus(&this.ssh.canvas_focus);
                cx.notify();
            })),
        )
        .child(
            icon_btn_tip(
                "ssh-tb-search",
                Icon::Search,
                ssh.search_open,
                "搜索终端输出",
                Some(find_kbd),
                pal,
            )
            .on_click(cx.listener(
                |this, _, window, cx| {
                    this.ssh.search_open = !this.ssh.search_open;
                    if this.ssh.search_open {
                        this.ssh.search_has_stepped = false;
                        this.ssh
                            .search_input
                            .update(cx, |i, cx| i.focus(window, cx));
                    } else {
                        window.focus(&this.ssh.canvas_focus);
                    }
                    cx.notify();
                },
            )),
        )
        .child(
            v3_btn(
                "ssh-tb-diagnose",
                "AI 诊断",
                Some(Icon::MessageSquare),
                if ssh.diagnose_drawer_open {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                let next = !this.ssh.diagnose_drawer_open;
                this.ssh.close_all_drawers(window, cx);
                this.ssh.diagnose_drawer_open = next;
                if next {
                    this.ssh.refresh_diagnose_preview();
                } else {
                    window.focus(&this.ssh.canvas_focus);
                }
                cx.notify();
            })),
        )
        .child(
            v3_btn(
                "ssh-tb-bcast",
                "广播",
                Some(Icon::RadioTower),
                if bc_enabled {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.ssh.toggle_broadcast_mode();
                cx.notify();
            })),
        )
        .child(
            v3_btn(
                "ssh-tb-files",
                "文件",
                Some(Icon::Folder),
                if sftp_open {
                    BtnKind::Active
                } else {
                    BtnKind::Ghost
                },
                false,
                pal,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                let next_open = this.ssh.sftp_mode == SftpViewMode::Hidden;
                this.ssh.close_all_drawers(window, cx);
                if next_open {
                    this.ssh.sftp_mode = SftpViewMode::Sidebar;
                    this.ssh.sftp_tab_id = this.ssh.active_tab_id.clone();
                    let dir = this.ssh.remote_sftp_dir.clone();
                    this.ssh.trigger_sftp_list(dir);
                } else {
                    window.focus(&this.ssh.canvas_focus);
                }
                cx.notify();
            })),
        )
        .child(
            icon_btn_tip(
                "ssh-tb-more",
                Icon::MoreHorizontal,
                ssh.more_menu_open,
                "更多终端操作（双终端、字号、高亮、导入）",
                None,
                pal,
            )
            .on_click(
                cx.listener(|this, _, _, cx| {
                    this.ssh.more_menu_open = !this.ssh.more_menu_open;
                    cx.notify();
                }),
            ),
        );

    // Compute cached search matches ONCE for both search bar and primary terminal pane!
    let search_query = if ssh.search_open {
        ssh.search_input.read(cx).value().to_string()
    } else {
        String::new()
    };
    let active_search_matches: Vec<usize> = if ssh.search_open && !search_query.trim().is_empty() {
        if let Some(tab) = active_tab {
            let key = (
                tab.id.clone(),
                tab.bytes_received(),
                search_query.trim().to_string(),
            );
            if ssh.cached_search_key.as_ref() == Some(&key) {
                ssh.cached_search_matches.clone()
            } else {
                let (_, all_lines) = tab.all_lines_with_snapshot();
                find_terminal_matching_lines(&all_lines, &search_query)
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Optional In-Terminal Search Strip
    let search_bar = if ssh.search_open {
        let match_count = active_search_matches.len();
        let counter_text = if search_query.trim().is_empty() {
            "输入关键词，回车跳转".to_string()
        } else if match_count == 0 {
            "0 处命中".to_string()
        } else {
            let cur = (ssh.search_match_idx % match_count) + 1;
            format!("第 {cur} / {match_count} 行")
        };
        let q_prev = search_query.clone();
        let q_next = search_query.clone();

        Some(
            h_flex()
                .flex_none()
                .w_full()
                .h(px(40.0))
                .pl(px(16.0))
                .pr(px(12.0))
                .gap(px(8.0))
                .items_center()
                .bg(pal.bg_2)
                .border_b_1()
                .border_color(pal.line)
                .child(icon_16(Icon::Search, pal.text_3))
                .child(
                    div()
                        .flex_none()
                        .w(px(240.0))
                        .child(v3_input_sm(&ssh.search_input, pal.bg_1, false)),
                )
                .child(
                    div()
                        .flex_none()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(if match_count > 0 {
                            pal.text_1
                        } else {
                            pal.text_3
                        })
                        .child(counter_text),
                )
                .child(
                    icon_btn_tip("ssh-search-prev", Icon::ChevronUp, false, "上一处匹配", None, pal).on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.ssh.step_search_match(&q_prev, false);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    icon_btn_tip("ssh-search-next", Icon::ChevronDown, false, "下一处匹配", None, pal).on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.ssh.step_search_match(&q_next, true);
                            cx.notify();
                        }),
                    ),
                )
                .child(div().flex_1())
                .child(
                    icon_btn_tip("ssh-search-close", Icon::X, false, "关闭搜索", Some("Esc"), pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.search_open = false;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        },
                    )),
                ),
        )
    } else {
        None
    };

    // Optional Broadcast Strip (with explicit per-tab mute chips so mute is NEVER hidden!)
    let broadcast_strip = if bc_enabled {
        Some(render_broadcast_strip(ssh, &bc_plan, pal, cx))
    } else {
        None
    };

    // Optional TOFU Host-Key Fingerprint Confirmation Banner
    let tofu_banner = ssh.pending_tofu.as_ref().map(|ch| {
        let is_mismatch = ch.is_mismatch;
        let bg = if is_mismatch { pal.danger_tint } else { pal.bg_2 };
        let border_col = if is_mismatch {
            pal.danger.opacity(0.4)
        } else {
            pal.accent_border
        };
        let heading = if is_mismatch {
            format!("主机 {} 的密钥指纹已变更，请核对后再决定是否信任", ch.host_port)
        } else {
            format!("首次连接 {}，请确认主机密钥指纹", ch.host_port)
        };
        let fp_detail = if let Some(exp) = &ch.expected_fingerprint {
            format!("原指纹：{exp}   新指纹：{}", ch.observed_fingerprint)
        } else {
            format!("SHA-256 指纹：{}", ch.observed_fingerprint)
        };
        v_flex()
            .flex_none()
            .w_full()
            .px(px(16.0))
            .py(px(10.0))
            .gap(px(6.0))
            .bg(bg)
            .border_b_1()
            .border_color(border_col)
            .child(
                h_flex()
                    .w_full()
                    .gap(px(8.0))
                    .items_center()
                    .child(icon_16(
                        if is_mismatch {
                            Icon::TriangleAlert
                        } else {
                            Icon::Shield
                        },
                        if is_mismatch { pal.danger } else { pal.accent },
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(13.0))
                            .line_height(px(20.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_1)
                            .child(heading),
                    )
                    .child(
                        v3_btn("tofu-cancel", "取消", None, BtnKind::Ghost, false, pal).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.ssh.pending_tofu = None;
                                this.ssh.status_msg = "已取消连接".into();
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        v3_btn(
                            "tofu-trust-connect",
                            if is_mismatch {
                                "覆盖指纹并继续"
                            } else {
                                "信任并连接"
                            },
                            None,
                            if is_mismatch {
                                BtnKind::Danger
                            } else {
                                BtnKind::Primary
                            },
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            let vault = this.vault.clone();
                            let wake = this.wake_notify.clone();
                            this.ssh.trust_pending_tofu_and_reconnect(vault, wake);
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_2)
                    .child(fp_detail),
            )
    });

    // Optional Disconnected Reconnect Strip (shown when active remote tab closed & not waiting TOFU)
    let reconnect_bar = active_tab
        .filter(|t| t.is_remote() && !t.is_alive() && ssh.pending_tofu.is_none())
        .map(|t| {
            let tid_re = t.id.clone();
            let log_opt = t.log_path.clone();
            h_flex()
                .flex_none()
                .w_full()
                .h(px(38.0))
                .px(px(16.0))
                .gap(px(8.0))
                .items_center()
                .bg(pal.bg_2)
                .border_b_1()
                .border_color(pal.line)
                .child(icon_16(Icon::Unplug, pal.text_3))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_2)
                        .child(format!("{} · {}", t.title, t.status_text)),
                )
                .when_some(log_opt, |el, lp| {
                    let lp_str = lp.display().to_string();
                    el.child(
                        v3_btn("ssh-reconn-copy-log", "复制日志路径", Some(Icon::Copy), BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(lp_str.clone()));
                                this.ssh.status_msg = "已复制会话日志路径".into();
                                cx.notify();
                            })),
                    )
                })
                .child(
                    v3_btn("ssh-reconnect-btn", "重新连接", Some(Icon::Sync), BtnKind::Primary, false, pal)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let vault = this.vault.clone();
                            let wake = this.wake_notify.clone();
                            this.ssh.reconnect_tab(&tid_re, vault, wake);
                            cx.notify();
                        })),
                )
        });

    // Optional 4A MFA prompt bar (Enter submit + auto-focus + Cancel button)
    let mfa_bar = active_tab.and_then(|t| t.mfa_prompt.clone()).map(|label| {
        h_flex()
            .flex_none()
            .w_full()
            .h(px(42.0))
            .px(px(16.0))
            .gap(px(8.0))
            .items_center()
            .bg(pal.bg_2)
            .border_b_1()
            .border_color(pal.line)
            .child(icon_16(Icon::Shield, pal.text_2))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(13.0))
                    .line_height(px(20.0))
                    .text_color(pal.text_1)
                    .child(label),
            )
            .child(
                div()
                    .flex_none()
                    .w(px(220.0))
                    .child(v3_input_sm(&ssh.mfa_input, pal.bg_1, true)),
            )
            .child(
                v3_btn("submit-mfa-code", "提交", None, BtnKind::Primary, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.ssh.submit_mfa_code(window, cx);
                        cx.notify();
                    }),
                ),
            )
            .child(
                v3_btn("cancel-mfa-code", "取消", None, BtnKind::Ghost, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.ssh.dismiss_mfa_prompt(window, cx);
                        cx.notify();
                    }),
                ),
            )
    });

    // Optional Zmodem protocol interactive banner (wired to real receive `sz` + send `rz`)
    let active_snap = active_tab.map(TerminalTab::snapshot);
    let active_zmodem = active_tab.and_then(|t| {
        let z = active_snap.as_ref().and_then(|s| s.last_zmodem)?;
        if t.dismissed_zmodem == Some(z) {
            None
        } else {
            Some(z)
        }
    });
    let zmodem_state = active_tab
        .map(|t| t.zmodem_state)
        .unwrap_or(ZmodemState::Idle);
    let show_zmodem = active_zmodem.is_some() || zmodem_state != ZmodemState::Idle;
    let zmodem_bar = if show_zmodem {
        let (lead_icon, trigger_msg) = match active_zmodem {
            Some(ZmodemTrigger::RemoteSendFile) => (Icon::Download, "检测到远端发起文件下载 (sz)"),
            Some(ZmodemTrigger::RemoteReceiveFile) => (Icon::Upload, "检测到远端等待文件上传 (rz)"),
            None => (Icon::Download, "ZMODEM 文件传输"),
        };
        let phase_lbl = zmodem_state_label(zmodem_state);
        let dir_hint = format!("保存目录：{}", ssh.zmodem_download_dir.display());
        let z_status = active_tab
            .map(|t| t.zmodem_note.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ssh.zmodem_status.clone());
        let show_send_row = matches!(active_zmodem, Some(ZmodemTrigger::RemoteReceiveFile))
            || matches!(
                zmodem_state,
                ZmodemState::SendingInit | ZmodemState::SendingFile | ZmodemState::SendingData
            );

        Some(
            v_flex()
                .flex_none()
                .w_full()
                .px(px(16.0))
                .py(px(8.0))
                .gap(px(6.0))
                .bg(pal.bg_2)
                .border_b_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .w_full()
                        .flex_wrap()
                        .gap(px(8.0))
                        .items_center()
                        .child(icon_16(lead_icon, pal.text_2))
                        .child(
                            div()
                                .text_size(px(13.0))
                                .line_height(px(20.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child(trigger_msg),
                        )
                        .child(
                            div()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_2)
                                .child(format!("阶段：{phase_lbl}")),
                        )
                        .child(div().flex_1())
                        .child(
                            v3_btn(
                                "zmodem-prepare-rx",
                                "接收文件 (sz)",
                                Some(Icon::Download),
                                BtnKind::Primary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ssh.zmodem_prepare_receive();
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn(
                                "zmodem-cancel-zcan",
                                "取消传输",
                                Some(Icon::CircleStop),
                                BtnKind::Danger,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ssh.zmodem_cancel_transfer();
                                cx.notify();
                            })),
                        )
                        .child(
                            v3_btn("dismiss-zmodem", "关闭", None, BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ssh.zmodem_reset(active_zmodem);
                                    cx.notify();
                                })),
                        ),
                )
                .when(show_send_row, |el| {
                    el.child(
                        h_flex()
                            .w_full()
                            .gap(px(8.0))
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(v3_input_sm(&ssh.zmodem_upload_input, pal.bg_1, true)),
                            )
                            .child(
                                browse_icon_btn("zmodem-browse-rz", "选择本地文件通过 Zmodem 发送", pal)
                                    .on_click(cx.listener(|_this, _, window, cx| {
                                        ui::pick_file_for(
                                            "选择待发送文件 (Zmodem rz)",
                                            window,
                                            cx,
                                            |this, path, window, cx| {
                                                let p = path.display().to_string();
                                                this.ssh
                                                    .zmodem_upload_input
                                                    .update(cx, |i, cx| i.set_value(p, window, cx));
                                                this.ssh.zmodem_start_send(window, cx);
                                                cx.notify();
                                            },
                                        );
                                    })),
                            )
                            .child(
                                v3_btn(
                                    "zmodem-send-rz",
                                    "发送文件 (rz)",
                                    Some(Icon::Upload),
                                    BtnKind::Secondary,
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.ssh.zmodem_start_send(window, cx);
                                    cx.notify();
                                })),
                            ),
                    )
                })
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(12.0))
                        .items_center()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_family(mono_font_family())
                                .truncate()
                                .child(dir_hint),
                        )
                        .when(!z_status.is_empty(), |el| {
                            el.child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_color(pal.text_2)
                                    .child(z_status),
                            )
                        }),
                ),
        )
    } else {
        None
    };

    // Dropdown menu for `更多` — wrapped with click-outside backdrop so clicking outside closes cleanly
    let more_menu = if ssh.more_menu_open {
        let active_hl = active_tab.and_then(|t| t.highlight_set_id.clone());
        let active_tid = active_tab.map(|t| t.id.clone());
        let active_hid = active_tab.and_then(|t| t.host_id.clone());
        let monitor_ok = active_tab.is_some_and(|t| t.monitor_policy.is_ok());

        let font_row = h_flex()
            .flex_none()
            .w_full()
            .h(px(32.0))
            .px(px(8.0))
            .gap(px(6.0))
            .items_center()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(format!("终端字号 {font_size}px")),
            )
            .child(
                v3_btn("ssh-font-dec", "A-", None, BtnKind::Ghost, false, pal)
                    .when(font_size <= 11, |el| el.opacity(0.45))
                    .on_click(cx.listener(|this, _, _, cx| {
                        let next = this.config.terminal_font_size.saturating_sub(1).max(11);
                        this.config.terminal_font_size = next;
                        this.save_config();
                        this.ssh.status_msg = format!("终端字号已调整为 {next}px");
                        cx.notify();
                    })),
            )
            .child(
                v3_btn("ssh-font-inc", "A+", None, BtnKind::Ghost, false, pal)
                    .when(font_size >= 18, |el| el.opacity(0.45))
                    .on_click(cx.listener(|this, _, _, cx| {
                        let next = (this.config.terminal_font_size + 1).min(18);
                        this.config.terminal_font_size = next;
                        this.save_config();
                        this.ssh.status_msg = format!("终端字号已调整为 {next}px");
                        cx.notify();
                    })),
            );

        let mut menu = v_flex()
            .id("ssh-more-menu")
            .absolute()
            .top(px(48.0))
            .right(px(12.0))
            .w(px(228.0))
            .max_h(px(480.0))
            .p(px(4.0))
            .gap(px(2.0))
            .rounded(dim::RAD_CARD)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line_2)
            .shadow_lg()
            .overflow_y_scrollbar()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .child(
                sidebar_row("ssh-m-local", Some(Icon::Terminal), "新建本机终端", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ssh.more_menu_open = false;
                        this.ssh.spawn_local_terminal();
                        cx.notify();
                    })),
            )
            .child(
                sidebar_row("ssh-m-add-host", Some(Icon::Plus), "添加主机", None, ssh.add_host_open && ssh.editing_host_id.is_none(), pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        let proj = this.active_project_id.clone();
                        this.ssh.open_add_host_drawer(proj, window, cx);
                        cx.notify();
                    })),
            );

        if let Some(hid) = active_hid {
            menu = menu.child(
                sidebar_row("ssh-m-edit-host", Some(Icon::Pencil), "编辑当前主机", None, false, pal)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.ssh.open_edit_host_drawer(&hid, window, cx);
                        cx.notify();
                    })),
            );
        }

        menu = menu
            .child(
                sidebar_row(
                    "ssh-m-tools",
                    Some(Icon::Activity),
                    "主机状态、隧道与日志",
                    None,
                    ssh.tools_drawer_open,
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    let next = !this.ssh.tools_drawer_open;
                    this.ssh.close_all_drawers(window, cx);
                    this.ssh.tools_drawer_open = next;
                    if next && this.ssh.active_tab().is_some_and(|t| t.monitor_policy.is_ok()) {
                        this.ssh.trigger_monitor_probe();
                    }
                    cx.notify();
                })),
            )
            .child(
                sidebar_row("ssh-m-import", Some(Icon::Download), "导入 ~/.ssh/config", None, false, pal)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.ssh.more_menu_open = false;
                        this.ssh.preview_import_ssh_config(window, cx);
                        cx.notify();
                    })),
            )
            .child(
                sidebar_row(
                    "ssh-m-portal",
                    Some(Icon::Link),
                    "从链接连接 4A",
                    None,
                    ssh.portal_bar_open,
                    pal,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.ssh.open_portal_drawer(window, cx);
                    cx.notify();
                })),
            )
            .child(div().flex_none().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
            .child(
                sidebar_row("ssh-m-copy", Some(Icon::Copy), "复制终端输出", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ssh.more_menu_open = false;
                        if let Some(tab) = this.ssh.active_tab_mut() {
                            tab.sync_scrollback();
                        }
                        if let Some(tab) = this.ssh.active_tab() {
                            let (_, all_lines) = tab.all_lines_with_snapshot();
                            let text = collect_terminal_output_text(&all_lines);
                            if text.is_empty() {
                                this.ssh.status_msg = "当前终端暂无输出可复制".into();
                            } else {
                                let count = text.lines().count();
                                cx.write_to_clipboard(ClipboardItem::new_string(text));
                                this.ssh.status_msg = format!("已复制 {count} 行终端输出");
                            }
                        } else {
                            this.ssh.status_msg = "当前无活跃终端会话".into();
                        }
                        cx.notify();
                    })),
            )
            .child(
                sidebar_row(
                    "ssh-m-dual",
                    Some(Icon::Columns2),
                    "双终端并排对比",
                    None,
                    ssh.dual_pane,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.ssh.more_menu_open = false;
                    this.ssh.dual_pane = !this.ssh.dual_pane;
                    if this.ssh.dual_pane {
                        if this.ssh.tabs.len() < 2 {
                            this.ssh.status_msg =
                                "已开启并排对比，再打开一个终端会话即可左右同时查看".into();
                        } else {
                            let resolved = this.ssh.resolved_secondary_tab_index();
                            this.ssh.secondary_tab_idx = resolved;
                            this.ssh.status_msg = "已开启双终端并排对比".into();
                        }
                    } else {
                        this.ssh.status_msg = "已切回单终端视图".into();
                    }
                    cx.notify();
                })),
            )
            .child(div().flex_none().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
            .child(font_row)
            .child(div().flex_none().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
            .child(
                sidebar_row("ssh-m-ctrlc", Some(Icon::CircleStop), "发送 Ctrl+C", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ssh.more_menu_open = false;
                        this.ssh.send_control_to_active("\x03", "Ctrl+C");
                        cx.notify();
                    })),
            )
            .child(
                sidebar_row("ssh-m-ctrld", Some(Icon::Power), "发送 Ctrl+D", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ssh.more_menu_open = false;
                        this.ssh.send_control_to_active("\x04", "Ctrl+D");
                        cx.notify();
                    })),
            )
            .child(
                sidebar_row("ssh-m-clear", Some(Icon::Trash), "清屏", None, false, pal).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.ssh.more_menu_open = false;
                        this.ssh.send_control_to_active("\x0c", "Ctrl+L");
                        cx.notify();
                    }),
                ),
            );

        if monitor_ok {
            menu = menu.child(
                sidebar_row("ssh-m-probe", Some(Icon::Activity), "刷新主机指标", None, false, pal)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ssh.more_menu_open = false;
                        this.ssh.trigger_monitor_probe();
                        cx.notify();
                    })),
            );
        }

        menu = menu.child(div().flex_none().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line));
        for set in &ssh.highlight_sets {
            let sid = set.id.clone();
            let on = active_hl.as_deref() == Some(set.id.as_str());
            menu = menu.child(
                sidebar_row(
                    SharedString::from(format!("ssh-m-hl-{}", set.id)),
                    Some(Icon::Highlighter),
                    format!("着色 · {}", set.name),
                    None,
                    on,
                    pal,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ssh.more_menu_open = false;
                    if let Some(t) = this.ssh.active_tab_mut() {
                        t.highlight_set_id = if t.highlight_set_id.as_deref() == Some(sid.as_str())
                        {
                            None
                        } else {
                            Some(sid.clone())
                        };
                    }
                    cx.notify();
                })),
            );
        }

        if let Some(tid) = active_tid {
            menu = menu
                .child(div().flex_none().my(px(4.0)).h(px(1.0)).w_full().bg(pal.line))
                .child(
                    sidebar_row("ssh-m-close", Some(Icon::X), "关闭当前会话", None, false, pal)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.ssh.more_menu_open = false;
                            this.ssh.request_close_tab(&tid);
                            cx.notify();
                        })),
                );
        }

        // Transparent click-outside backdrop so clicking anywhere outside closes `more_menu`.
        Some(
            div()
                .id("ssh-more-backdrop")
                .absolute()
                .inset_0()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, window, cx| {
                        this.ssh.more_menu_open = false;
                        window.focus(&this.ssh.canvas_focus);
                        cx.notify();
                    }),
                )
                .child(menu),
        )
    } else {
        None
    };

    let sftp_drawer = if sftp_open {
        Some(render_sftp_drawer(app, pal, cx))
    } else {
        None
    };
    let diagnose_drawer = if ssh.diagnose_drawer_open {
        Some(render_diagnose_drawer(app, pal, cx))
    } else {
        None
    };
    let add_host_drawer = if ssh.add_host_open {
        Some(render_add_host_drawer(app, pal, cx))
    } else {
        None
    };
    let portal_drawer = if ssh.portal_bar_open {
        Some(render_portal_drawer(app, pal, cx))
    } else {
        None
    };
    let gateway_drawer = if ssh.gateway_drawer_id.is_some() {
        Some(render_gateway_drawer(app, pal, cx))
    } else {
        None
    };
    let import_drawer = if ssh.pending_import_hosts.is_some() {
        Some(render_import_preview_drawer(app, pal, cx))
    } else {
        None
    };
    let tools_drawer = if ssh.tools_drawer_open {
        Some(render_tools_drawer(app, pal, cx))
    } else {
        None
    };

    let has_modal_drawer = diagnose_drawer.is_some()
        || add_host_drawer.is_some()
        || portal_drawer.is_some()
        || gateway_drawer.is_some()
        || import_drawer.is_some()
        || tools_drawer.is_some();

    // Anchor right-side overlay drawers strictly inside the terminal workspace below all top strips
    // so Broadcast `停止广播`, Search, TOFU, MFA, and Zmodem controls are NEVER obstructed!
    let body_stage = v_flex()
        .relative()
        .flex_1()
        .min_h_0()
        .w_full()
        .overflow_hidden()
        .child(render_terminal_canvas_and_composer_with_matches(
            app,
            true,
            &active_search_matches,
            pal,
            window,
            cx,
        ))
        .when(has_modal_drawer, |el| {
            el.child(
                div()
                    .id("ssh-drawer-backdrop")
                    .absolute()
                    .inset_0()
                    .bg(pal.scrim.opacity(0.35))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.ssh.close_all_drawers(window, cx);
                        window.focus(&this.ssh.canvas_focus);
                        cx.notify();
                    })),
            )
        })
        .when_some(sftp_drawer, |el, d| el.child(d))
        .when_some(diagnose_drawer, |el, d| el.child(d))
        .when_some(add_host_drawer, |el, d| el.child(d))
        .when_some(portal_drawer, |el, d| el.child(d))
        .when_some(gateway_drawer, |el, d| el.child(d))
        .when_some(import_drawer, |el, d| el.child(d))
        .when_some(tools_drawer, |el, d| el.child(d));

    div()
        .relative()
        .size_full()
        .key_context("SshWorkspace")
        .overflow_hidden()
        .child(
            v_flex()
                .size_full()
                .overflow_hidden()
                .child(top_bar)
                .when_some(search_bar, |el, s| el.child(s))
                .when_some(broadcast_strip, |el, b| el.child(b))
                .when_some(tofu_banner, |el, b| el.child(b))
                .when_some(reconnect_bar, |el, b| el.child(b))
                .when_some(mfa_bar, |el, b| el.child(b))
                .when_some(zmodem_bar, |el, b| el.child(b))
                .child(body_stage),
        )
        .when_some(more_menu, |el, m| el.child(m))
        .into_any_element()
}

/// Shared Broadcast warning & per-tab mute/emergency-stop strip (reused by both full SSH view and Split View!).
pub fn render_broadcast_strip(
    ssh: &SshViewState,
    bc_plan: &mod_ssh::BroadcastPlan,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let primary_msg = if bc_plan.requires_prod_confirm {
        format!(
            "广播中 · {} 台主机（含 {} 台生产）",
            bc_plan.active_targets.len(),
            bc_plan.affected_prod_names.len()
        )
    } else {
        format!("广播中 · {} 台主机", bc_plan.active_targets.len())
    };
    let skipped_msg = if !bc_plan.skipped_not_ready.is_empty() {
        format!("未就绪已跳过：{}", bc_plan.skipped_not_ready.join("、"))
    } else {
        String::new()
    };

    let mut mute_chips = h_flex()
        .id("bc-mute-chips")
        .flex_1()
        .min_w_0()
        .overflow_x_scroll()
        .gap(px(4.0))
        .items_center();
    for (idx, t) in ssh.tabs.iter().enumerate() {
        let tid = t.id.clone();
        let label = if !t.is_alive() {
            format!("{} (断开)", t.title)
        } else if t.muted {
            format!("{} (已静默)", t.title)
        } else {
            t.title.clone()
        };
        let muted = t.muted || !t.is_alive();
        mute_chips = mute_chips.child(
            div()
                .id(("bc-mute-chip", idx))
                .flex_none()
                .h(px(22.0))
                .px(px(7.0))
                .flex()
                .items_center()
                .gap(px(4.0))
                .rounded(px(4.0))
                .bg(if muted { pal.bg_2 } else { pal.bg_1 })
                .border_1()
                .border_color(if muted { pal.line } else { pal.danger.opacity(0.4) })
                .text_size(px(11.0))
                .line_height(px(14.0))
                .text_color(if muted { pal.text_3 } else { pal.text_1 })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ssh.toggle_tab_muted(&tid);
                    cx.notify();
                }))
                .child(label),
        );
    }

    h_flex()
        .flex_none()
        .w_full()
        .min_h(px(36.0))
        .pl(px(16.0))
        .pr(px(12.0))
        .py(px(4.0))
        .gap(px(8.0))
        .items_center()
        .bg(pal.danger_tint)
        .border_b_1()
        .border_color(pal.line)
        .child(icon_16(Icon::RadioTower, pal.danger))
        .child(
            div()
                .flex_none()
                .text_size(px(12.0))
                .line_height(px(18.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.text_1)
                .child(primary_msg),
        )
        .when(!skipped_msg.is_empty(), |el| {
            el.child(
                div()
                    .flex_none()
                    .max_w(px(160.0))
                    .truncate()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(skipped_msg),
            )
        })
        .child(mute_chips)
        .child(
            v3_btn("bc-panic-stop", "停止广播", None, BtnKind::Secondary, false, pal).on_click(
                cx.listener(|this, _, _, cx| {
                    this.ssh.broadcast.panic_stop();
                    this.ssh.pending_confirm = None;
                    this.ssh.status_msg = "已停止广播".into();
                    cx.notify();
                }),
            ),
        )
}

struct TerminalPaneRenderOpts<'a> {
    pane_id: &'static str,
    is_primary: bool,
    show_header: bool,
    can_cycle_secondary: bool,
    font_px: f32,
    search_query: &'a str,
    precomputed_matches: Option<&'a [usize]>,
    focused_match_idx: usize,
    canvas_focus: Option<FocusHandle>,
}

fn render_single_terminal_pane(
    app: &AtelierApp,
    tab: &TerminalTab,
    opts: &TerminalPaneRenderOpts<'_>,
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let ssh = &app.ssh;
    let highlight_sets = &ssh.highlight_sets;
    let active_set = tab
        .highlight_set_id
        .as_deref()
        .and_then(|id| highlight_sets.iter().find(|s| s.id == id));
    let (snap, all_lines) = tab.all_lines_with_snapshot();
    let hist_len = snap.history_lines.min(all_lines.len());
    let total_lines = all_lines.len();
    let viewport_rows = snap.rows.max(1);
    let scroll_offset = tab.scroll_offset.min(hist_len);
    let end_idx = total_lines.saturating_sub(scroll_offset);
    let start_idx = end_idx.saturating_sub(viewport_rows);

    let owned_matches;
    let matches: &[usize] = if let Some(pre) = opts.precomputed_matches {
        pre
    } else if !opts.search_query.trim().is_empty() {
        owned_matches = find_terminal_matching_lines(&all_lines, opts.search_query);
        &owned_matches
    } else {
        &[]
    };
    let match_set: HashSet<usize> = matches.iter().copied().collect();
    let focused_line = if opts.is_primary && !matches.is_empty() {
        Some(matches[opts.focused_match_idx % matches.len()])
    } else {
        None
    };

    let line_h = (opts.font_px * 1.68).round().max(18.0);
    let empty_h = (line_h - 2.0).max(16.0);
    let cursor_h = (opts.font_px + 3.0).max(12.0);
    let cell_w = ssh.term_cell_w.get().clamp(5.0, 20.0);
    let canvas_focused = opts
        .canvas_focus
        .as_ref()
        .is_some_and(|fh| fh.is_focused(window));
    let ime_marked = if opts.is_primary {
        ssh.term_ime.read(cx).marked_text.clone()
    } else {
        String::new()
    };
    let sel_range = ssh.normalized_term_selection(&tab.id);
    // `snap.cursor_row` already includes `snap.history_lines` from `snapshot_with_history`!
    let cursor_global_row = snap.cursor_row;

    let tab_id_wheel = tab.id.clone();
    let tab_id_up = tab.id.clone();
    let tab_id_down = tab.id.clone();
    let tab_id_bottom = tab.id.clone();
    let tab_id_promote = tab.id.clone();
    let tab_id_promote_canvas = tab.id.clone();
    let tab_id_sel = tab.id.clone();

    let pane_header = if opts.show_header {
        let sec_tab_opts: Vec<DropdownItem<usize>> = ssh
            .tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| ssh.active_tab_id.as_deref() != Some(t.id.as_str()))
            .map(|(i, t)| DropdownItem::new(i, t.title.clone(), t.id == tab.id))
            .collect();
        Some(
            h_flex()
                .flex_none()
                .w_full()
                .h(px(40.0))
                .px(px(12.0))
                .gap(px(8.0))
                .items_center()
                .bg(pal.bg_1)
                .border_b_1()
                .border_color(pal.line)
                .child(status_dot(tab.is_alive(), pal))
                .when_some(env_badge(&tab.env, pal), |el, b| el.child(b))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(13.0))
                        .line_height(px(20.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(tab.title.clone()),
                )
                .child(
                    div()
                        .flex_none()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(if opts.is_primary {
                            pal.text_2
                        } else {
                            pal.text_3
                        })
                        .child(if opts.is_primary { "主终端" } else { "对比" }),
                )
                .when(!opts.is_primary && opts.can_cycle_secondary, |el| {
                    el.child(ui::v3_select_ghost(
                        "ssh-dual-pick-dd",
                        "切换会话",
                        sec_tab_opts,
                        pal,
                        cx,
                        |this, idx, _window, cx| {
                            this.ssh.secondary_tab_idx = Some(idx);
                            cx.notify();
                        },
                    ))
                })
                .when(!opts.is_primary, |el| {
                    el.child(
                        v3_btn("ssh-dual-promote", "设为主控", None, BtnKind::Ghost, false, pal)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                let prev_active = this
                                    .ssh
                                    .active_tab_id
                                    .as_deref()
                                    .and_then(|aid| this.ssh.tabs.iter().position(|t| t.id == aid));
                                this.ssh.select_tab(tab_id_promote.clone());
                                this.ssh.secondary_tab_idx = prev_active;
                                window.focus(&this.ssh.canvas_focus);
                                cx.notify();
                            })),
                    )
                }),
        )
    } else {
        None
    };

    // Scrollback status & controls strip (only visible while actively viewing scrollback history)
    let scroll_strip = if scroll_offset > 0 {
        let info = format!("回溯历史 · 已上翻 {scroll_offset} 行（缓冲 {hist_len} 行）");
        Some(
            h_flex()
                .flex_none()
                .w_full()
                .h(px(36.0))
                .px(px(12.0))
                .gap(px(8.0))
                .items_center()
                .bg(pal.bg_1)
                .border_b_1()
                .border_color(pal.line)
                .child(icon_14(Icon::History, pal.text_2))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_1)
                        .child(info),
                )
                .child(
                    v3_btn(
                        SharedString::from(format!("{}-sb-up", opts.pane_id)),
                        "上翻",
                        Some(Icon::ChevronUp),
                        BtnKind::Ghost,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(t) = this.ssh.tabs.iter_mut().find(|t| t.id == tab_id_up) {
                            t.scroll_up(8);
                        }
                        cx.notify();
                    })),
                )
                .child(
                    v3_btn(
                        SharedString::from(format!("{}-sb-dn", opts.pane_id)),
                        "下翻",
                        Some(Icon::ChevronDown),
                        BtnKind::Ghost,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(t) = this.ssh.tabs.iter_mut().find(|t| t.id == tab_id_down) {
                            t.scroll_down(8);
                        }
                        cx.notify();
                    })),
                )
                .child(
                    v3_btn(
                        SharedString::from(format!("{}-sb-bot", opts.pane_id)),
                        "回底",
                        Some(Icon::ArrowDown),
                        BtnKind::Secondary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(t) =
                            this.ssh.tabs.iter_mut().find(|t| t.id == tab_id_bottom)
                        {
                            t.scroll_to_bottom();
                        }
                        cx.notify();
                    })),
                ),
        )
    } else {
        None
    };

    // Quiet terminal output canvas (`term_bg`, NEVER a red border!)
    let mut rows_col = v_flex()
        .w_full()
        .px(px(20.0))
        .py(px(16.0))
        .gap(px(2.0));

    for (global_idx, line) in all_lines.iter().enumerate().take(end_idx).skip(start_idx) {
        let is_cursor_row = global_idx == cursor_global_row && scroll_offset == 0;
        let is_match = match_set.contains(&global_idx);
        let is_focused_match = focused_line == Some(global_idx);
        let row_sel_cols: Option<(usize, usize)> = sel_range.and_then(|((r0, c0), (r1, c1))| {
            if global_idx < r0 || global_idx > r1 {
                None
            } else {
                let sc = if global_idx == r0 { c0 } else { 0 };
                let ec = if global_idx == r1 { c1 } else { usize::MAX };
                Some((sc, ec))
            }
        });

        if line.is_empty() && !is_cursor_row && !is_match && row_sel_cols.is_none() {
            rows_col = rows_col.child(div().flex_none().h(px(empty_h)));
            continue;
        }
        let ansi_spans = snap.styled_lines.get(global_idx).map(Vec::as_slice);
        let line_for_sel = line.clone();
        let tab_for_row = tab_id_sel.clone();
        let is_primary_row = opts.is_primary;

        let mut row = h_flex()
            .id((SharedString::from(format!("{}-r", opts.pane_id)), global_idx))
            .flex_none()
            .w_full()
            .min_h(px(line_h))
            .items_center()
            .font_family(mono_font_family())
            .text_size(px(opts.font_px))
            .line_height(px(line_h))
            .text_color(pal.text_1)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, evt: &MouseDownEvent, window, cx| {
                    cx.stop_propagation();
                    if !is_primary_row {
                        let prev_active = this
                            .ssh
                            .active_tab_id
                            .as_deref()
                            .and_then(|aid| this.ssh.tabs.iter().position(|t| t.id == aid));
                        this.ssh.select_tab(tab_for_row.clone());
                        this.ssh.secondary_tab_idx = prev_active;
                    }
                    window.focus(&this.ssh.canvas_focus);
                    let origin = this.ssh.term_canvas_origin.get();
                    let cw = this.ssh.term_cell_w.get().clamp(5.0, 20.0);
                    let rel_x = (f32::from(evt.position.x) - f32::from(origin.x) - 20.0).max(0.0);
                    let col = (rel_x / cw).floor() as usize;
                    this.ssh.term_sel_tab_id = Some(tab_for_row.clone());
                    if evt.click_count >= 3 {
                        // Triple-click selects whole line & copies
                        this.ssh.term_sel_anchor = Some((global_idx, 0));
                        this.ssh.term_sel_cursor = Some((global_idx, usize::MAX));
                        this.ssh.term_sel_dragging = false;
                        if !line_for_sel.trim().is_empty() {
                            cx.write_to_clipboard(ClipboardItem::new_string(line_for_sel.clone()));
                            this.ssh.status_msg = "已选中并复制整行".into();
                        }
                    } else if evt.click_count == 2 {
                        // Double-click selects word (IP / path / token) under cursor!
                        let (ws, we) = word_col_range_at(&line_for_sel, col);
                        this.ssh.term_sel_anchor = Some((global_idx, ws));
                        this.ssh.term_sel_cursor = Some((global_idx, we));
                        this.ssh.term_sel_dragging = false;
                        let _ = this.ssh.copy_term_selection(cx);
                    } else {
                        this.ssh.term_sel_anchor = Some((global_idx, col));
                        this.ssh.term_sel_cursor = Some((global_idx, col));
                        this.ssh.term_sel_dragging = true;
                    }
                    cx.notify();
                }),
            );

        if is_focused_match {
            row = row
                .px(px(4.0))
                .rounded(px(4.0))
                .bg(pal.accent_selection)
                .border_l_2()
                .border_color(pal.accent);
        } else if is_match {
            row = row.px(px(4.0)).rounded(px(4.0)).bg(pal.accent_selection);
        }

        if is_cursor_row {
            let (prefix, under_cursor, suffix, pad_spaces, cur_start, cur_end) =
                if let (Some(bs), Some(be)) = (snap.cursor_byte_start, snap.cursor_byte_end)
                    && bs < be
                    && be <= line.len()
                    && line.is_char_boundary(bs)
                    && line.is_char_boundary(be)
                {
                    (
                        line[..bs].to_string(),
                        Some(line[bs..be].to_string()),
                        line[be..].to_string(),
                        0usize,
                        bs,
                        be,
                    )
                } else if snap.cursor_byte_start.is_none() {
                    let len = line.len();
                    (
                        line.clone(),
                        None,
                        String::new(),
                        snap.cursor_pad_spaces,
                        len,
                        len,
                    )
                } else {
                    let (p, u, s, pad) = split_line_at_visual_col(line, snap.cursor_col);
                    let ps = p.len();
                    let pe = ps + u.as_ref().map_or(0, String::len);
                    (p, u, s, pad, ps, pe)
                };

            let row_sel_bytes = row_sel_cols.map(|(sc, ec)| {
                let s = visual_col_to_byte_idx(line, sc);
                let e = if ec == usize::MAX {
                    line.len()
                } else {
                    visual_col_to_byte_idx(line, ec)
                };
                (s, e)
            });

            if !prefix.is_empty() {
                let prefix_spans = ansi_spans.map(|s| slice_term_spans(s, 0..cur_start));
                let mut runs = build_combined_terminal_runs(
                    &prefix,
                    prefix_spans.as_deref(),
                    active_set,
                    pal,
                );
                if let Some((sb, eb)) = row_sel_bytes {
                    overlay_selection_highlight(&mut runs, &prefix, 0, sb, eb, pal.accent_selection);
                }
                if runs.is_empty() {
                    row = row.child(div().flex_none().whitespace_nowrap().child(prefix));
                } else {
                    row = row.child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .child(StyledText::new(prefix).with_highlights(runs)),
                    );
                }
            }
            if pad_spaces > 0 {
                row = row.child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .child(" ".repeat(pad_spaces)),
                );
            }
            // Live IME preedit text inline right before cursor!
            if !ime_marked.is_empty() {
                row = row.child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .px(px(2.0))
                        .bg(pal.accent_selection)
                        .border_b_2()
                        .border_color(pal.accent)
                        .text_color(pal.text_1)
                        .child(ime_marked.clone()),
                );
            }
            if let Some(ch_str) = under_cursor {
                if snap.show_cursor {
                    if canvas_focused {
                        row = row.child(
                            div()
                                .flex_none()
                                .whitespace_nowrap()
                                .bg(pal.accent)
                                .text_color(pal.on_accent)
                                .child(ch_str),
                        );
                    } else {
                        row = row.child(
                            div()
                                .flex_none()
                                .whitespace_nowrap()
                                .border_1()
                                .border_color(pal.accent_border)
                                .text_color(pal.text_1)
                                .child(ch_str),
                        );
                    }
                } else {
                    let under_spans = ansi_spans.map(|s| slice_term_spans(s, cur_start..cur_end));
                    let runs = build_combined_terminal_runs(
                        &ch_str,
                        under_spans.as_deref(),
                        active_set,
                        pal,
                    );
                    if runs.is_empty() {
                        row = row.child(div().flex_none().whitespace_nowrap().child(ch_str));
                    } else {
                        row = row.child(
                            div()
                                .flex_none()
                                .whitespace_nowrap()
                                .child(StyledText::new(ch_str).with_highlights(runs)),
                        );
                    }
                }
            } else if snap.show_cursor {
                if canvas_focused {
                    row = row.child(
                        div()
                            .flex_none()
                            .w(px(cell_w.round().max(7.0)))
                            .h(px(cursor_h))
                            .bg(pal.accent),
                    );
                } else {
                    row = row.child(
                        div()
                            .flex_none()
                            .w(px(cell_w.round().max(7.0)))
                            .h(px(cursor_h))
                            .border_1()
                            .border_color(pal.accent_border),
                    );
                }
            }
            if !suffix.is_empty() {
                let suffix_spans = ansi_spans.map(|s| slice_term_spans(s, cur_end..line.len()));
                let mut runs = build_combined_terminal_runs(
                    &suffix,
                    suffix_spans.as_deref(),
                    active_set,
                    pal,
                );
                if let Some((sb, eb)) = row_sel_bytes {
                    overlay_selection_highlight(
                        &mut runs,
                        &suffix,
                        cur_end,
                        sb,
                        eb,
                        pal.accent_selection,
                    );
                }
                if runs.is_empty() {
                    row = row.child(div().flex_none().whitespace_nowrap().child(suffix));
                } else {
                    row = row.child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .child(StyledText::new(suffix).with_highlights(runs)),
                    );
                }
            }
        } else if !line.is_empty() {
            let mut runs = build_combined_terminal_runs(line, ansi_spans, active_set, pal);
            if let Some((sc, ec)) = row_sel_cols {
                let sb = visual_col_to_byte_idx(line, sc);
                let eb = if ec == usize::MAX {
                    line.len()
                } else {
                    visual_col_to_byte_idx(line, ec)
                };
                overlay_selection_highlight(&mut runs, line, 0, sb, eb, pal.accent_selection);
            }
            if runs.is_empty() {
                row = row.child(div().flex_none().whitespace_nowrap().child(line.clone()));
            } else {
                row = row.child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .child(StyledText::new(line.clone()).with_highlights(runs)),
                );
            }
        }
        rows_col = rows_col.child(row);
    }

    // Measure exact canvas origin, exact monospace cell advance, and bind native OS IME handler!
    let origin_cell = ssh.term_canvas_origin.clone();
    let cursor_bounds_cell = ssh.term_cursor_bounds.clone();
    let cell_w_cell = ssh.term_cell_w.clone();
    let ime_entity = ssh.term_ime.clone();
    let fh_for_ime = opts.canvas_focus.clone();
    let font_px_meas = opts.font_px;
    let cur_vis_row = cursor_global_row.saturating_sub(start_idx) as f32;
    let cur_vis_col = snap.cursor_col as f32;
    let is_primary_meas = opts.is_primary;

    let ime_and_metrics_layer = gpui::canvas(
        move |bounds, window, _cx| {
            if is_primary_meas {
                origin_cell.set(bounds.origin);
                let run = TextRun {
                    len: 1,
                    font: font(mono_font_family()),
                    color: Hsla::white(),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let shaped = window.text_system().shape_line(
                    "M".into(),
                    px(font_px_meas),
                    &[run],
                    None,
                );
                let cw = f32::from(shaped.width).clamp(5.0, 20.0);
                cell_w_cell.set(cw);
                let cx_px = bounds.origin.x + px(20.0 + cur_vis_col * cw);
                let cy_px = bounds.origin.y + px(16.0 + cur_vis_row * (line_h + 2.0));
                cursor_bounds_cell.set(Bounds::new(
                    point(cx_px, cy_px),
                    size(px(cw), px(line_h)),
                ));
            }
            bounds
        },
        move |bounds, _pre, window, cx| {
            if let Some(fh) = &fh_for_ime {
                window.handle_input(fh, ElementInputHandler::new(bounds, ime_entity.clone()), cx);
            }
        },
    )
    .absolute()
    .inset_0();

    let tab_id_drag = tab.id.clone();
    let line_stride = line_h + 2.0;
    let is_primary_pane = opts.is_primary;

    let mut canvas = div()
        .id(SharedString::from(opts.pane_id))
        .relative()
        .flex_1()
        .min_h_0()
        .w_full()
        .bg(pal.term_bg)
        .overflow_x_scroll()
        .cursor_text()
        .on_scroll_wheel(cx.listener(move |this, evt: &ScrollWheelEvent, _, cx| {
            let delta = evt.delta.pixel_delta(px(line_stride));
            let dy: f32 = delta.y.into();
            if dy.abs() <= 0.05 {
                return;
            }
            this.ssh.term_wheel_accum += dy;
            let lines_delta = (this.ssh.term_wheel_accum / line_stride).trunc() as isize;
            if lines_delta == 0 {
                return;
            }
            this.ssh.term_wheel_accum -= (lines_delta as f32) * line_stride;
            if let Some(t) = this.ssh.tabs.iter_mut().find(|t| t.id == tab_id_wheel) {
                let steps = lines_delta.unsigned_abs().clamp(1, 6);
                if t.alt_screen_mode() {
                    // Forward mouse wheel smoothly to vim / less / htop / tmux in alternate screen!
                    let seq_one = if lines_delta > 0 {
                        if t.app_cursor_mode() { "\x1bOA" } else { "\x1b[A" }
                    } else if t.app_cursor_mode() {
                        "\x1bOB"
                    } else {
                        "\x1b[B"
                    };
                    let seq = seq_one.repeat(steps.min(3));
                    let _ = t.send_raw(&seq, false);
                } else if !t.history_lines.is_empty() {
                    if lines_delta > 0 {
                        t.scroll_up(steps);
                    } else {
                        t.scroll_down(steps);
                    }
                }
                cx.notify();
            }
        }))
        .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
            if !this.ssh.term_sel_dragging {
                return;
            }
            if ev.pressed_button != Some(MouseButton::Left) {
                this.ssh.term_sel_dragging = false;
                cx.notify();
                return;
            }
            if this.ssh.term_sel_tab_id.as_deref() != Some(tab_id_drag.as_str()) {
                return;
            }
            let origin = this.ssh.term_canvas_origin.get();
            let cw = this.ssh.term_cell_w.get().clamp(5.0, 20.0);
            let rel_x = (f32::from(ev.position.x) - f32::from(origin.x) - 20.0).max(0.0);
            let rel_y = (f32::from(ev.position.y) - f32::from(origin.y) - 16.0).max(0.0);
            let row_off = (rel_y / line_stride).floor() as usize;
            let row = (start_idx + row_off).min(end_idx.saturating_sub(1));
            let col = (rel_x / cw).round() as usize;
            if this.ssh.term_sel_cursor != Some((row, col)) {
                this.ssh.term_sel_cursor = Some((row, col));
                cx.notify();
            }
        }))
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                if this.ssh.term_sel_dragging {
                    this.ssh.term_sel_dragging = false;
                    cx.notify();
                }
            }),
        )
        .child(ime_and_metrics_layer)
        .child(rows_col);

    if let Some(fh) = opts.canvas_focus.clone() {
        let fh_click = fh.clone();
        canvas = canvas
            .key_context("SshTerminalCanvas")
            .track_focus(&fh)
            // Intercept `Tab` and `Shift+Tab` BEFORE `gpui_component::Root`'s focus-cycling action!
            .on_action(cx.listener(|this, _: &SshCanvasTab, _, cx| {
                if this.ssh.send_canvas_sequence("\t") {
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &SshCanvasShiftTab, _, cx| {
                if this.ssh.send_canvas_sequence("\x1b[Z") {
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.ssh.clear_term_selection();
                    window.focus(&fh_click);
                    cx.notify();
                }),
            )
            .on_key_down(cx.listener(|this, evt: &KeyDownEvent, window, cx| {
                if this.ssh.handle_canvas_key_down(evt, window, cx) {
                    cx.stop_propagation();
                    cx.notify();
                }
            }));
    } else if !is_primary_pane {
        // Clicking anywhere on the secondary compare pane immediately promotes & focuses it!
        canvas = canvas.on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                let prev_active = this
                    .ssh
                    .active_tab_id
                    .as_deref()
                    .and_then(|aid| this.ssh.tabs.iter().position(|t| t.id == aid));
                this.ssh.select_tab(tab_id_promote_canvas.clone());
                this.ssh.secondary_tab_idx = prev_active;
                window.focus(&this.ssh.canvas_focus);
                cx.notify();
            }),
        );
    }

    let has_sel = sel_range.is_some();
    let app_weak_term = cx.entity().downgrade();
    let canvas_with_ctx = div()
        .id(SharedString::from(format!("{}-ctx", opts.pane_id)))
        .flex_1()
        .min_h_0()
        .w_full()
        .flex()
        .flex_col()
        .child(canvas.context_menu(move |menu, _window, _cx| {
            let w1 = app_weak_term.clone();
            let w2 = app_weak_term.clone();
            let w3 = app_weak_term.clone();
            let w4 = app_weak_term.clone();
            let w5 = app_weak_term.clone();
            menu.item(
                PopupMenuItem::new("复制选中内容")
                    .disabled(!has_sel)
                    .on_click(move |_, _window, cx| {
                        let _ = w1.update(cx, |this, cx| {
                            this.ssh.copy_term_selection(cx);
                            cx.notify();
                        });
                    }),
            )
            .item(PopupMenuItem::new("粘贴到终端").on_click(move |_, window, cx| {
                if let Some(item) = cx.read_from_clipboard()
                    && let Some(txt) = item.text()
                    && !txt.is_empty()
                {
                    let _ = w2.update(cx, |this, cx| {
                        this.ssh.handle_canvas_paste(&txt, window, cx);
                        cx.notify();
                    });
                }
            }))
            .separator()
            .item(PopupMenuItem::new("搜索终端输出").on_click(move |_, window, cx| {
                let _ = w3.update(cx, |this, cx| {
                    this.ssh.search_open = true;
                    this.ssh.search_has_stepped = false;
                    this.ssh
                        .search_input
                        .update(cx, |i, cx| i.focus(window, cx));
                    cx.notify();
                });
            }))
            .item(PopupMenuItem::new("清屏 (Ctrl+L)").on_click(move |_, window, cx| {
                let _ = w4.update(cx, |this, cx| {
                    this.ssh.send_canvas_sequence("\x0c");
                    window.focus(&this.ssh.canvas_focus);
                    cx.notify();
                });
            }))
            .item(PopupMenuItem::new("复制全部终端输出").on_click(move |_, _window, cx| {
                let _ = w5.update(cx, |this, cx| {
                    if let Some(t) = this.ssh.active_tab() {
                        let (_, lines) = t.all_lines_with_snapshot();
                        let text = lines.join("\n");
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        this.ssh.status_msg = "已复制全部终端输出".into();
                        cx.notify();
                    }
                });
            }))
        }));

    v_flex()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .when_some(pane_header, |el, h| el.child(h))
        .when_some(scroll_strip, |el, s| el.child(s))
        .child(canvas_with_ctx)
}

/// Shared terminal grid canvas + safety confirmation + brass pencil-draft composer.
/// Reused by both full SSH view and Split Runbook+Terminal view.
pub fn render_terminal_canvas_and_composer(
    app: &AtelierApp,
    show_quick_chips: bool,
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> Div {
    render_terminal_canvas_and_composer_with_matches(app, show_quick_chips, &[], pal, window, cx)
}

fn render_terminal_canvas_and_composer_with_matches(
    app: &AtelierApp,
    show_quick_chips: bool,
    precomputed_matches: &[usize],
    pal: &AtelierPalette,
    window: &Window,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let ssh = &app.ssh;
    let active_tab = ssh.active_tab();
    let font_px = f32::from(app.config.terminal_font_size.clamp(11, 18));
    let search_query = if ssh.search_open {
        ssh.search_input.read(cx).value().to_string()
    } else {
        String::new()
    };
    let password_prompt_detected = active_tab
        .map(|t| looks_like_password_prompt(&t.cursor_line_text()))
        .unwrap_or(false);

    // 1. Terminal output viewport (single pane or draggable side-by-side dual-pane compare)
    let term_area: AnyElement = if let Some(primary) = active_tab {
        let secondary_idx = if show_quick_chips {
            ssh.resolved_secondary_tab_index()
        } else {
            None
        };
        if let Some(sec_i) = secondary_idx
            && let Some(secondary) = ssh.tabs.get(sec_i)
        {
            let left_opts = TerminalPaneRenderOpts {
                pane_id: "ssh-terminal-canvas",
                is_primary: true,
                show_header: true,
                can_cycle_secondary: false,
                font_px,
                search_query: &search_query,
                precomputed_matches: Some(precomputed_matches),
                focused_match_idx: ssh.search_match_idx,
                canvas_focus: Some(ssh.canvas_focus.clone()),
            };
            let right_opts = TerminalPaneRenderOpts {
                pane_id: "ssh-terminal-canvas-secondary",
                is_primary: false,
                show_header: true,
                can_cycle_secondary: ssh.tabs.len() > 2,
                font_px,
                search_query: &search_query,
                precomputed_matches: None,
                focused_match_idx: 0,
                canvas_focus: None,
            };
            let dual_ratio = app.ssh_dual_ratio.clamp(0.25, 0.75);
            let dual_resizing = app
                .active_resize
                .is_some_and(|d| d.target == ResizeTarget::SshDualPane);
            let avail_w = (f32::from(window.viewport_size().width)
                - if app.sidebar_collapsed {
                    0.0
                } else {
                    app.sidebar_width
                })
            .max(400.0);
            h_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(
                    v_flex()
                        .flex_basis(relative(dual_ratio))
                        .flex_shrink()
                        .h_full()
                        .min_w(px(200.0))
                        .overflow_hidden()
                        .child(render_single_terminal_pane(
                            app, primary, &left_opts, pal, window, cx,
                        )),
                )
                .child(
                    ui::resize_divider_v("ssh-dual-resize", dual_resizing, pal)
                        .tooltip(ui::tip("拖动调整双终端比例 · 双击还原 5:5"))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                if ev.click_count >= 2 {
                                    this.ssh_dual_ratio = 0.50;
                                    cx.notify();
                                } else {
                                    this.begin_resize(
                                        ResizeTarget::SshDualPane,
                                        ev.position,
                                        this.ssh_dual_ratio,
                                        avail_w,
                                        cx,
                                    );
                                }
                            }),
                        ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.0))
                        .h_full()
                        .overflow_hidden()
                        .child(render_single_terminal_pane(
                            app, secondary, &right_opts, pal, window, cx,
                        )),
                )
                .into_any_element()
        } else {
            let opts = TerminalPaneRenderOpts {
                pane_id: "ssh-terminal-canvas",
                is_primary: true,
                show_header: false,
                can_cycle_secondary: false,
                font_px,
                search_query: &search_query,
                precomputed_matches: Some(precomputed_matches),
                focused_match_idx: ssh.search_match_idx,
                canvas_focus: Some(ssh.canvas_focus.clone()),
            };
            let need_second_hint = show_quick_chips && ssh.dual_pane && ssh.tabs.len() < 2;
            v_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .when(need_second_hint, |el| {
                    el.child(
                        h_flex()
                            .flex_none()
                            .w_full()
                            .h(px(36.0))
                            .px(px(16.0))
                            .gap(px(8.0))
                            .items_center()
                            .bg(pal.bg_2)
                            .border_b_1()
                            .border_color(pal.line)
                            .child(icon_14(Icon::Columns2, pal.text_3))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(12.0))
                                    .line_height(px(16.0))
                                    .text_color(pal.text_2)
                                    .child("并排对比已开启，再打开一个终端会话即可左右对照"),
                            )
                            .child(
                                v3_btn(
                                    "ssh-dual-spawn-second",
                                    "新建本机终端",
                                    Some(Icon::Plus),
                                    BtnKind::Secondary,
                                    false,
                                    pal,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let prev_idx = this.ssh.tabs.len().saturating_sub(1);
                                    this.ssh.spawn_local_terminal();
                                    this.ssh.secondary_tab_idx = Some(prev_idx);
                                    cx.notify();
                                })),
                            ),
                    )
                })
                .child(render_single_terminal_pane(
                    app, primary, &opts, pal, window, cx,
                ))
                .into_any_element()
        }
    } else {
        v_flex()
            .id("ssh-terminal-canvas")
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(pal.term_bg)
            .items_center()
            .justify_center()
            .gap(px(12.0))
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(pal.text_3)
                    .child("当前没有打开的终端会话"),
            )
            .child(
                v3_btn(
                    "empty-spawn-local",
                    "打开本机终端",
                    Some(Icon::Terminal),
                    BtnKind::Primary,
                    true,
                    pal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.ssh.spawn_local_terminal();
                    cx.notify();
                })),
            )
            .into_any_element()
    };

    // 2. SafetyGuard / Prod Broadcast / Runbook `confirm=true` two-step confirmation strip
    let confirm_strip = ssh.pending_confirm.as_ref().map(|pending| {
        v_flex()
            .flex_none()
            .w_full()
            .px(px(16.0))
            .py(px(12.0))
            .gap(px(8.0))
            .bg(pal.danger_tint)
            .border_t_1()
            .border_color(pal.danger.opacity(0.35))
            .child(
                h_flex()
                    .w_full()
                    .gap(px(8.0))
                    .items_center()
                    .child(icon_16(Icon::TriangleAlert, pal.danger))
                    .when(pending.is_prod, |el| el.child(env_badge("prod", pal).unwrap()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(13.0))
                            .line_height(px(20.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_1)
                            .child(format!(
                                "确认{}给 {}：{}",
                                if pending.is_broadcast { "广播" } else { "发送" },
                                pending.target_names.join("、"),
                                pending.reasons.join("；")
                            )),
                    )
                    .child(
                        v3_btn("cancel-danger-exec", "取消", None, BtnKind::Secondary, false, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ssh.cancel_pending_dispatch();
                                cx.notify();
                            })),
                    )
                    .child(
                        v3_btn("confirm-danger-exec", "确认发送", None, BtnKind::Danger, false, pal)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.ssh.confirm_pending_dispatch(window, cx);
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .id("ssh-confirm-cmd-scroll")
                    .w_full()
                    .max_h(px(120.0))
                    .px(px(12.0))
                    .py(px(8.0))
                    .rounded(dim::RAD_BTN)
                    .bg(pal.bg_0)
                    .overflow_scroll()
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(18.0))
                    .text_color(pal.text_1)
                    .child(pending.command.clone()),
            )
    });

    // 3. Bottom Composer with Quick Command Chips (honoring Runbook overrides & `confirm_before_run`) + Secret mode + Brass Draft!
    let quick_cmds = app.knowledge.ssh_quick_commands();
    let quick_bar = if show_quick_chips && !quick_cmds.is_empty() {
        let mut row = h_flex()
            .w_full()
            .min_w_0()
            .mb(px(10.0))
            .gap(px(8.0))
            .items_center()
            .flex_wrap()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child("指令");

        let overrides = app.knowledge.effective_runbook_overrides(cx);
        for (i, snippet) in quick_cmds.iter().take(5).enumerate() {
            let cmd = snippet.render_command(&overrides);
            let title = snippet.title.clone();
            let force_confirm = snippet.confirm_required;
            row = row.child(
                chip_btn(("ssh-quick-cmd", i), snippet.title.clone(), pal).on_click(cx.listener(
                    move |this, _, window, cx| {
                        // Safety redline: ONLY fill composer as draft, NEVER auto-send Enter!
                        this.ssh
                            .fill_compose_bar_with_confirm(&cmd, &title, force_confirm, window, cx);
                        cx.notify();
                    },
                )),
            );
        }
        let doc_hint = app
            .knowledge
            .selected_parsed
            .as_ref()
            .map(|p| format!("来自 {}", p.frontmatter.title))
            .unwrap_or_default();
        if !doc_hint.is_empty() {
            row = row.child(div().flex_1()).child(
                div()
                    .max_w(px(220.0))
                    .truncate()
                    .child(doc_hint),
            );
        }
        Some(row)
    } else {
        None
    };

    let is_draft = ssh.compose_draft_source.is_some();
    let bc_enabled = ssh.broadcast.is_enabled();
    let bc_count = ssh.broadcast.active_count();
    let has_text = if ssh.compose_secret_mode {
        !ssh.compose_secret_input.read(cx).value().is_empty()
    } else {
        !ssh.compose_input.read(cx).value().trim().is_empty()
    };
    #[cfg(target_os = "macos")]
    let send_hint_key = if ssh.compose_secret_mode { "⏎" } else { "⌘⏎" };
    #[cfg(not(target_os = "macos"))]
    let send_hint_key = if ssh.compose_secret_mode { "⏎" } else { "⌃⏎" };

    let has_history = !ssh.compose_history.is_empty();
    let sub_line: AnyElement = if ssh.compose_secret_mode {
        h_flex()
            .w_full()
            .min_w_0()
            .mt(px(8.0))
            .gap(px(8.0))
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_2)
            .child(icon_14(Icon::KeyRound, pal.accent))
            .child("私密输入模式：内容掩码发送，不写入会话日志，不留命令历史")
            .into_any_element()
    } else if let Some(src) = &ssh.compose_draft_source {
        h_flex()
            .w_full()
            .min_w_0()
            .mt(px(8.0))
            .gap(px(12.0))
            .flex_wrap()
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(pencil_label("草稿", pal))
            .child(div().min_w_0().truncate().child(src.clone()))
            .when_some(ssh.compose_draft_warn.clone(), |el, warn| {
                el.child(
                    h_flex()
                        .gap(px(6.0))
                        .items_center()
                        .text_color(pal.text_2)
                        .child(icon_14(Icon::TriangleAlert, pal.danger))
                        .child(warn),
                )
            })
            .into_any_element()
    } else if password_prompt_detected {
        h_flex()
            .w_full()
            .min_w_0()
            .mt(px(8.0))
            .gap(px(8.0))
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_2)
            .child(icon_14(Icon::ShieldCheck, pal.accent))
            .child("检测到密码提示：可直接点击画布键入，或切换到右侧「私密输入」（均不落盘日志）")
            .into_any_element()
    } else {
        h_flex()
            .w_full()
            .min_w_0()
            .mt(px(8.0))
            .gap(px(8.0))
            .items_center()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(if let Some(sent) = &ssh.last_sent_info {
                h_flex()
                    .gap(px(6.0))
                    .items_center()
                    .child(icon_14(Icon::Check, pal.text_3))
                    .child(sent.clone())
                    .into_any_element()
            } else {
                div()
                    .child("支持拖选复制与中文直输 · 双击选中单词 · 三击选整行 · 右键菜单")
                    .into_any_element()
            })
            .child(div().flex_1())
            .when(has_history, |el| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap(px(2.0))
                        .items_center()
                        .child(
                            icon_btn_tip(
                                "ssh-hist-prev",
                                Icon::ChevronUp,
                                false,
                                "上一条命令历史",
                                Some("Alt+↑"),
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.ssh.step_compose_history(true, window, cx);
                                cx.notify();
                            })),
                        )
                        .child(
                            icon_btn_tip(
                                "ssh-hist-next",
                                Icon::ChevronDown,
                                false,
                                "下一条命令历史",
                                Some("Alt+↓"),
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.ssh.step_compose_history(false, window, cx);
                                cx.notify();
                            })),
                        ),
                )
            })
            .into_any_element()
    };

    let send_btn = if is_draft || has_text {
        v3_btn(
            "compose-send-active",
            if ssh.compose_secret_mode {
                "私密发送"
            } else {
                "发送"
            },
            None,
            BtnKind::Primary,
            true,
            pal,
        )
        .child(kbd_on_pri(send_hint_key, pal))
    } else {
        v3_btn("compose-send-active", "发送", None, BtnKind::Secondary, true, pal)
            .child(kbd(send_hint_key, pal))
    }
    .on_click(cx.listener(|this, _, window, cx| {
        this.ssh.request_dispatch_compose(false, window, cx);
        cx.notify();
    }));

    let secret_toggle_btn = icon_btn_tip(
        "compose-secret-toggle",
        Icon::KeyRound,
        ssh.compose_secret_mode || password_prompt_detected,
        "私密输入模式（掩码发送，不落盘日志）",
        None,
        pal,
    )
    .on_click(cx.listener(|this, _, window, cx| {
        this.ssh.compose_secret_mode = !this.ssh.compose_secret_mode;
        if this.ssh.compose_secret_mode {
            this.ssh
                .compose_secret_input
                .update(cx, |i, cx| i.focus(window, cx));
        } else {
            this.ssh
                .compose_secret_input
                .update(cx, |i, cx| i.set_value(String::new(), window, cx));
            this.ssh
                .compose_input
                .update(cx, |i, cx| i.focus(window, cx));
        }
        cx.notify();
    }));

    let collapse_btn = icon_btn_tip(
        "compose-collapse-toggle",
        if ssh.compose_collapsed {
            Icon::ChevronUp
        } else {
            Icon::ChevronDown
        },
        false,
        if ssh.compose_collapsed {
            "展开底部命令输入栏"
        } else {
            "收起底部命令输入栏（增大终端视野）"
        },
        None,
        pal,
    )
    .on_click(cx.listener(|this, _, window, cx| {
        this.ssh.compose_collapsed = !this.ssh.compose_collapsed;
        if this.ssh.compose_collapsed {
            window.focus(&this.ssh.canvas_focus);
        }
        cx.notify();
    }));

    let composer = if ssh.compose_collapsed && !is_draft && !ssh.compose_secret_mode {
        h_flex()
            .flex_none()
            .w_full()
            .h(px(36.0))
            .px(px(16.0))
            .gap(px(8.0))
            .items_center()
            .border_t_1()
            .border_color(pal.line)
            .bg(pal.bg_1)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child("底部命令栏已收起 · 可直接在上方终端交互、拖选复制与中文直输"),
            )
            .child(secret_toggle_btn)
            .child(collapse_btn)
    } else {
        let mut compose_box = h_flex()
            .w_full()
            .key_context("SshCompose")
            .p(px(12.0))
            .gap(px(12.0))
            .items_end()
            .rounded(dim::RAD_CARD)
            .bg(pal.bg_2)
            .border_1();

        if ssh.compose_secret_mode || is_draft {
            compose_box = compose_box
                .border_dashed()
                .border_color(pal.accent_border);
        } else {
            compose_box = compose_box.border_color(pal.line);
        }

        let editor_widget: AnyElement = if ssh.compose_secret_mode {
            div()
                .w_full()
                .child(v3_input_sm(&ssh.compose_secret_input, pal.bg_1, true))
                .into_any_element()
        } else {
            div()
                .w_full()
                .h(px(48.0))
                .child(bare_textarea(&ssh.compose_input, true))
                .into_any_element()
        };

        compose_box = compose_box
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(editor_widget)
                    .child(sub_line),
            )
            .child(
                h_flex()
                    .flex_none()
                    .gap(px(8.0))
                    .items_center()
                    .child(collapse_btn)
                    .child(secret_toggle_btn)
                    .when(bc_enabled && !ssh.compose_secret_mode, |el| {
                        el.child(
                            v3_btn(
                                "compose-broadcast",
                                format!("广播到 {bc_count} 台"),
                                None,
                                BtnKind::Ghost,
                                true,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.ssh.request_dispatch_compose(true, window, cx);
                                cx.notify();
                            })),
                        )
                    })
                    .child(send_btn),
            );

        v_flex()
            .flex_none()
            .w_full()
            .px(px(16.0))
            .pt(px(12.0))
            .pb(px(16.0))
            .border_t_1()
            .border_color(pal.line)
            .when_some(quick_bar, |el, q| el.child(q))
            .child(compose_box)
    };

    v_flex()
        .flex_1()
        .min_h_0()
        .w_full()
        .overflow_hidden()
        .child(term_area)
        .when_some(confirm_strip, |el, c| el.child(c))
        .child(composer)
}

/// Right overlay SFTP Files Drawer (`.drawer`, 360px or 560px in dual-pane mode, clamped to viewport).
fn render_sftp_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    let dual = ssh.sftp_mode == SftpViewMode::DualPane;
    let width = if dual { px(560.0) } else { px(360.0) };
    let remote_parent = {
        let trimmed = ssh.remote_sftp_dir.trim_end_matches('/');
        if trimmed.is_empty() {
            None
        } else if let Some((parent, _)) = trimmed.rsplit_once('/') {
            Some(if parent.is_empty() {
                "/".to_string()
            } else {
                parent.to_string()
            })
        } else {
            Some("/".to_string())
        }
    };

    let visible_remote: Vec<&SftpEntry> = ssh
        .remote_entries
        .iter()
        .filter(|e| ssh.sftp_show_hidden || !e.name.starts_with('.'))
        .collect();

    let mut remote_list = v_flex().w_full().gap(px(2.0));
    if visible_remote.is_empty() {
        remote_list = remote_list.child(
            div()
                .flex_none()
                .px(px(8.0))
                .py(px(16.0))
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child(if ssh.remote_entries.is_empty() {
                    "连接远程主机后点击刷新查看目录"
                } else {
                    "当前目录仅含隐藏文件，可点击顶部「点文件」按钮显示"
                }),
        );
    } else {
        for (i, entry) in visible_remote.iter().enumerate() {
            let path = entry.path.clone();
            let entry_dl = (*entry).clone();
            let is_dir = entry.is_dir;
            let ic = if is_dir { Icon::Folder } else { Icon::FileText };
            let perm_str = format!("{:03o}", entry.permissions & 0o777);
            let sz = if is_dir {
                perm_str.clone()
            } else {
                format!("{} · {perm_str}", format_bytes_human(entry.size_bytes))
            };
            let confirming_del =
                ssh.sftp_pending_delete_path.as_deref() == Some(entry.path.as_str());
            let is_sel = ssh.sftp_selected_remote_path.as_deref() == Some(entry.path.as_str());
            let row_grp: SharedString = format!("sftp-rgrp-{i}").into();
            let path_sel = path.clone();
            let path_open = path.clone();
            let entry_ctx = (*entry).clone();
            let app_weak_sftp = cx.entity().downgrade();

            let mut row = h_flex()
                .id(("sftp-rem", i))
                .group(row_grp.clone())
                .flex_none()
                .w_full()
                .min_h(dim::ROW_H)
                .px(px(8.0))
                .gap(px(4.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .bg(if is_sel {
                    pal.raise_2
                } else {
                    Hsla::transparent_black()
                })
                .cursor_pointer()
                .hover({
                    let hbg = if is_sel { pal.raise_2 } else { pal.raise };
                    move |s| s.bg(hbg)
                })
                .on_click(cx.listener(move |this, evt: &ClickEvent, _, cx| {
                    this.ssh.sftp_selected_remote_path = Some(path_sel.clone());
                    if evt.click_count() >= 2 {
                        if is_dir {
                            this.ssh.trigger_sftp_list(path_open.clone());
                        } else {
                            this.ssh.trigger_sftp_open_edit(path_open.clone());
                        }
                    }
                    cx.notify();
                }))
                .child(icon_16(ic, pal.text_3))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(if is_sel { pal.text_1 } else { pal.text_2 })
                        .child(entry.name.clone()),
                )
                .when(!confirming_del && !dual, |el| {
                    el.child(
                        div()
                            .flex_none()
                            .font_family(mono_font_family())
                            .text_size(px(11.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .child(sz),
                    )
                });

            if confirming_del {
                let p_del = path.clone();
                row = row
                    .child(
                        v3_btn(("sftp-del-ok", i), "确认删除", None, BtnKind::Danger, false, pal)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.ssh.trigger_sftp_remove(p_del.clone(), is_dir);
                                cx.notify();
                            })),
                    )
                    .child(
                        icon_btn_tip(("sftp-del-no", i), Icon::X, false, "取消删除", None, pal)
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.ssh.sftp_pending_delete_path = None;
                                this.ssh.sftp_pending_delete_is_dir = false;
                                cx.notify();
                            })),
                    );
            } else {
                let p_edit = path.clone();
                let p_open_btn = path.clone();
                let mut quick_actions = h_flex()
                    .flex_none()
                    .gap(px(2.0))
                    .items_center()
                    .when(!is_sel, |el| {
                        el.opacity(0.0)
                            .group_hover(row_grp, |s| s.opacity(1.0))
                    });
                if is_dir {
                    quick_actions = quick_actions.child(
                        icon_btn_tip(
                            ("sftp-open", i),
                            Icon::FolderOpen,
                            false,
                            "打开目录（也可双击）",
                            None,
                            pal,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.ssh.trigger_sftp_list(p_open_btn.clone());
                            cx.notify();
                        })),
                    );
                } else {
                    quick_actions = quick_actions
                        .child(
                            icon_btn_tip(
                                ("sftp-edit", i),
                                Icon::Pencil,
                                false,
                                "在线编辑（< 5 MiB）",
                                None,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.ssh.trigger_sftp_open_edit(p_edit.clone());
                                cx.notify();
                            })),
                        )
                        .child(
                            icon_btn_tip(
                                ("sftp-dl", i),
                                Icon::Download,
                                false,
                                "另存为到本地...",
                                None,
                                pal,
                            )
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                let ent = entry_dl.clone();
                                let dir = this.ssh.local_sftp_dir.clone();
                                let fname = ent.name.clone();
                                ui::pick_save_file_for(
                                    dir,
                                    Some(fname),
                                    window,
                                    cx,
                                    move |this, dest, _window, cx| {
                                        this.ssh.trigger_sftp_download_to(&ent, dest);
                                        cx.notify();
                                    },
                                );
                            })),
                        );
                }
                row = row.child(quick_actions);
            }

            let wrapped_row = ui::with_context_menu(
                ("sftp-rem-ctx", i),
                row,
                move |mut menu, _window, _cx| {
                    let e = entry_ctx.clone();
                    if e.is_dir {
                        let w = app_weak_sftp.clone();
                        let p = e.path.clone();
                        menu = menu.item(PopupMenuItem::new("打开目录").on_click(
                            move |_, _window, cx| {
                                let _ = w.update(cx, |this, cx| {
                                    this.ssh.trigger_sftp_list(p.clone());
                                    cx.notify();
                                });
                            },
                        ));
                    } else {
                        let w1 = app_weak_sftp.clone();
                        let p1 = e.path.clone();
                        let w2 = app_weak_sftp.clone();
                        let e2 = e.clone();
                        let w3 = app_weak_sftp.clone();
                        let e3 = e.clone();
                        menu = menu
                            .item(PopupMenuItem::new("在线编辑").on_click(
                                move |_, _window, cx| {
                                    let _ = w1.update(cx, |this, cx| {
                                        this.ssh.trigger_sftp_open_edit(p1.clone());
                                        cx.notify();
                                    });
                                },
                            ))
                            .item(PopupMenuItem::new("快速下载到本地目录").on_click(
                                move |_, _window, cx| {
                                    let _ = w2.update(cx, |this, cx| {
                                        this.ssh.trigger_sftp_download(&e2);
                                        cx.notify();
                                    });
                                },
                            ))
                            .item(PopupMenuItem::new("另存为...").on_click(
                                move |_, window, cx| {
                                    let _ = w3.update(cx, |this, cx| {
                                        let dir = this.ssh.local_sftp_dir.clone();
                                        let fname = e3.name.clone();
                                        let ent = e3.clone();
                                        ui::pick_save_file_for(
                                            dir,
                                            Some(fname),
                                            window,
                                            cx,
                                            move |this, dest, _window, cx| {
                                                this.ssh.trigger_sftp_download_to(&ent, dest);
                                                cx.notify();
                                            },
                                        );
                                    });
                                },
                            ));
                    }
                    let w_ren = app_weak_sftp.clone();
                    let p_ren = e.path.clone();
                    let n_ren = e.name.clone();
                    let w_chm = app_weak_sftp.clone();
                    let p_chm = e.path.clone();
                    let perms = e.permissions;
                    let w_del = app_weak_sftp.clone();
                    let p_del = e.path.clone();
                    let d_del = e.is_dir;
                    menu.separator()
                        .item(PopupMenuItem::new("重命名").on_click(move |_, window, cx| {
                            let _ = w_ren.update(cx, |this, cx| {
                                this.ssh
                                    .begin_sftp_rename(p_ren.clone(), n_ren.clone(), window, cx);
                                cx.notify();
                            });
                        }))
                        .item(PopupMenuItem::new("修改权限 (chmod)").on_click(
                            move |_, window, cx| {
                                let _ = w_chm.update(cx, |this, cx| {
                                    this.ssh.begin_sftp_chmod(p_chm.clone(), perms, window, cx);
                                    cx.notify();
                                });
                            },
                        ))
                        .separator()
                        .item(PopupMenuItem::new("删除").on_click(move |_, _window, cx| {
                            let _ = w_del.update(cx, |this, cx| {
                                this.ssh.sftp_pending_delete_path = Some(p_del.clone());
                                this.ssh.sftp_pending_delete_is_dir = d_del;
                                cx.notify();
                            });
                        }))
                },
            );
            remote_list = remote_list.child(wrapped_row);
        }
    }

    let rename_bar = ssh.sftp_rename_target.as_ref().map(|target| {
        h_flex()
            .flex_none()
            .w_full()
            .px(px(12.0))
            .py(px(8.0))
            .gap(px(6.0))
            .items_center()
            .bg(pal.bg_1)
            .border_t_1()
            .border_color(pal.line)
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(format!(
                        "重命名 {}",
                        Path::new(target)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(target)
                    )),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(v3_input_sm(&ssh.sftp_rename_input, pal.bg_0, true)),
            )
            .child(
                v3_btn("sftp-ren-ok", "确定", None, BtnKind::Primary, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.ssh.confirm_sftp_rename(window, cx);
                        cx.notify();
                    }),
                ),
            )
            .child(
                icon_btn_tip("sftp-ren-cancel", Icon::X, false, "取消重命名", None, pal).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.ssh.sftp_rename_target = None;
                        cx.notify();
                    },
                )),
            )
    });

    let chmod_bar = ssh.sftp_chmod_target.as_ref().map(|target| {
        h_flex()
            .flex_none()
            .w_full()
            .px(px(12.0))
            .py(px(8.0))
            .gap(px(6.0))
            .items_center()
            .bg(pal.bg_1)
            .border_t_1()
            .border_color(pal.line)
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child(format!(
                        "权限 {}",
                        Path::new(target)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(target)
                    )),
            )
            .child(
                div()
                    .flex_none()
                    .w(px(88.0))
                    .child(v3_input_sm(&ssh.sftp_chmod_input, pal.bg_0, true)),
            )
            .child(
                v3_btn("sftp-chmod-ok", "应用", None, BtnKind::Primary, false, pal).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.ssh.confirm_sftp_chmod(window, cx);
                        cx.notify();
                    }),
                ),
            )
            .child(
                icon_btn_tip("sftp-chmod-cancel", Icon::X, false, "取消修改权限", None, pal).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.ssh.sftp_chmod_target = None;
                        cx.notify();
                    },
                )),
            )
    });

    let local_pane = if dual {
        let parent_dir = ssh.local_sftp_dir.parent().map(Path::to_path_buf);
        let mut local_list = v_flex().w_full().gap(px(2.0));
        for (i, item) in ssh.local_entries.iter().take(80).enumerate() {
            let p = item.path.clone();
            let p_up = item.path.clone();
            let is_dir = item.is_dir;
            let mut row = h_flex()
                .id(("sftp-loc", i))
                .flex_none()
                .w_full()
                .min_h(dim::ROW_H)
                .px(px(8.0))
                .gap(px(6.0))
                .items_center()
                .rounded(dim::RAD_ROW)
                .cursor_pointer()
                .hover({
                    let hbg = pal.raise;
                    move |s| s.bg(hbg)
                })
                .child(icon_16(
                    if is_dir { Icon::Folder } else { Icon::FileText },
                    pal.text_3,
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_2)
                        .child(item.name.clone()),
                );
            if is_dir {
                row = row.on_click(cx.listener(move |this, _, _, cx| {
                    this.ssh.navigate_local_sftp(p.clone());
                    cx.notify();
                }));
            } else {
                let sz = format_bytes_human(item.size_bytes);
                row = row
                    .child(
                        div()
                            .flex_none()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(sz),
                    )
                    .child(
                        icon_btn_tip(("sftp-loc-up-file", i), Icon::Upload, false, "上传到远端当前目录", None, pal).on_click(
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.ssh
                                    .trigger_sftp_upload_local(p_up.to_string_lossy().to_string());
                                cx.notify();
                            }),
                        ),
                    );
            }
            local_list = local_list.child(row);
        }
        Some(
            v_flex()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .h_full()
                .pr(px(8.0))
                .gap(px(6.0))
                .border_r_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .flex_none()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child("本机"),
                        )
                        .when_some(parent_dir, |el, parent| {
                            el.child(
                                v3_btn("sftp-loc-up", "上级", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.ssh.navigate_local_sftp(parent.clone());
                                        cx.notify();
                                    })),
                            )
                        }),
                )
                .child(
                    div()
                        .id("sftp-loc-scroll")
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .overflow_y_scrollbar()
                        .child(local_list),
                ),
        )
    } else {
        None
    };

    let edit_box = ssh.remote_edit_handle.as_ref().map(|handle| {
        v_flex()
            .flex_none()
            .p(px(12.0))
            .gap(px(8.0))
            .border_t_1()
            .border_color(pal.line)
            .bg(pal.bg_1)
            .child(
                h_flex()
                    .w_full()
                    .gap(px(8.0))
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_1)
                            .truncate()
                            .child(handle.remote_path.clone()),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .gap(px(4.0))
                            .child(
                                v3_btn("sftp-save-edit", "保存", None, BtnKind::Primary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.ssh.trigger_sftp_save_edit(cx);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                icon_btn_tip("sftp-close-edit", Icon::X, false, "关闭文件编辑", None, pal).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.ssh.remote_edit_handle = None;
                                        cx.notify();
                                    }),
                                ),
                            ),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .h(px(132.0))
                    .p(px(8.0))
                    .rounded(dim::RAD_ROW)
                    .bg(pal.bg_0)
                    .border_1()
                    .border_color(pal.line)
                    .child(bare_textarea(&ssh.remote_edit_input, true)),
            )
    });

    // SFTP status & recent transfer queue footer (shows explicit error reason on failure!)
    let recent_tasks: Vec<_> = ssh.transfer_queue.tasks.iter().rev().take(3).collect();
    let mut transfer_footer = v_flex()
        .flex_none()
        .px(px(12.0))
        .py(px(8.0))
        .gap(px(4.0))
        .border_t_1()
        .border_color(pal.line)
        .bg(pal.bg_1)
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(if ssh.sftp_status_is_error {
                    pal.danger
                } else {
                    pal.text_2
                })
                .child(ssh.sftp_status.clone()),
        );
    for task in recent_tasks {
        let dir_ic = match task.direction {
            TransferDirection::Upload => Icon::Upload,
            TransferDirection::Download => Icon::Download,
        };
        let state_lbl = match task.state {
            TransferState::Queued => "排队中",
            TransferState::Running => "传输中",
            TransferState::Paused => "已暂停",
            TransferState::Completed => "已完成",
            TransferState::Failed => "失败",
        };
        let state_col = match task.state {
            TransferState::Completed => pal.live,
            TransferState::Failed => pal.danger,
            _ => pal.text_3,
        };
        let fname = Path::new(&task.remote_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&task.remote_path)
            .to_string();
        transfer_footer = transfer_footer.child(
            v_flex()
                .w_full()
                .gap(px(2.0))
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(6.0))
                        .items_center()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .child(icon_14(dir_ic, pal.text_3))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono_font_family())
                                .text_color(pal.text_2)
                                .child(fname),
                        )
                        .child(
                            div()
                                .flex_none()
                                .font_family(mono_font_family())
                                .text_color(pal.text_3)
                                .child(format_bytes_human(task.transferred_bytes)),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_color(state_col)
                                .child(state_lbl),
                        ),
                )
                .when_some(task.error.clone(), |el, err| {
                    el.child(
                        div()
                            .w_full()
                            .pl(px(20.0))
                            .text_size(px(11.0))
                            .line_height(px(15.0))
                            .text_color(pal.danger)
                            .child(err),
                    )
                }),
        );
    }

    v_flex()
        .id("ssh-sftp-drawer")
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .w(width)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
        .child(
            h_flex()
                .flex_none()
                .h(dim::TOOL_H)
                .pl(px(16.0))
                .pr(px(8.0))
                .gap(px(6.0))
                .items_center()
                .border_b_1()
                .border_color(pal.line)
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child("文件"),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .child(ssh.remote_sftp_dir.clone()),
                )
                .child(
                    v3_btn(
                        "sftp-toggle-hidden",
                        "点文件",
                        None,
                        if ssh.sftp_show_hidden {
                            BtnKind::Active
                        } else {
                            BtnKind::Ghost
                        },
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.ssh.toggle_sftp_hidden();
                        cx.notify();
                    })),
                )
                .child(
                    icon_btn_tip("sftp-toggle-dual", Icon::Columns2, dual, if dual { "切换为单栏 SFTP" } else { "切换为本地/远端双栏" }, None, pal).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.ssh.sftp_mode = if this.ssh.sftp_mode == SftpViewMode::DualPane {
                                SftpViewMode::Sidebar
                            } else {
                                SftpViewMode::DualPane
                            };
                            cx.notify();
                        },
                    )),
                )
                .child(
                    icon_btn_tip("close-sftp-panel", Icon::X, false, "关闭 SFTP 面板", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.sftp_mode = SftpViewMode::Hidden;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            v_flex()
                .flex_none()
                .px(px(12.0))
                .py(px(8.0))
                .gap(px(8.0))
                .border_b_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(6.0))
                        .items_center()
                        .when_some(remote_parent, |el, parent| {
                            el.child(
                                v3_btn("sftp-rem-up", "上级", None, BtnKind::Ghost, false, pal)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.ssh.trigger_sftp_list(parent.clone());
                                        cx.notify();
                                    })),
                            )
                        })
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input_sm(&ssh.remote_sftp_path_input, pal.bg_1, true)),
                        )
                        .child(
                            v3_btn(
                                "sftp-refresh-btn",
                                if ssh.sftp_busy { "刷新中" } else { "刷新" },
                                None,
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .when(ssh.sftp_busy, |el| el.opacity(0.55))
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
                    h_flex()
                        .w_full()
                        .gap(px(6.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input_sm(&ssh.sftp_upload_path_input, pal.bg_1, true)),
                        )
                        .child(
                            browse_icon_btn("sftp-browse-up", "从本机选择文件立即上传", pal)
                                .on_click(cx.listener(|_this, _, window, cx| {
                                    ui::pick_file_for(
                                        "选择要上传到远端的文件",
                                        window,
                                        cx,
                                        |this, path, _window, cx| {
                                            this.ssh
                                                .trigger_sftp_upload_local(path.display().to_string());
                                            cx.notify();
                                        },
                                    );
                                })),
                        )
                        .child(
                            v3_btn(
                                "sftp-upload-btn",
                                "上传",
                                Some(Icon::Upload),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                let raw = this
                                    .ssh
                                    .sftp_upload_path_input
                                    .read(cx)
                                    .value()
                                    .to_string();
                                if this.ssh.trigger_sftp_upload_local(raw) {
                                    this.ssh
                                        .sftp_upload_path_input
                                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                                }
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(6.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(v3_input_sm(&ssh.sftp_mkdir_input, pal.bg_1, false)),
                        )
                        .child(
                            v3_btn(
                                "sftp-mkdir-btn",
                                "新建目录",
                                Some(Icon::Plus),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, window, cx| {
                                let raw = this.ssh.sftp_mkdir_input.read(cx).value().to_string();
                                if this.ssh.trigger_sftp_mkdir(raw) {
                                    this.ssh
                                        .sftp_mkdir_input
                                        .update(cx, |i, cx| i.set_value(String::new(), window, cx));
                                }
                                cx.notify();
                            })),
                        ),
                ),
        )
        .child(
            h_flex()
                .flex_1()
                .min_h_0()
                .p(px(8.0))
                .gap(px(8.0))
                .overflow_hidden()
                .when_some(local_pane, |el, lp| el.child(lp))
                .child(
                    div()
                        .id("sftp-rem-scroll")
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .h_full()
                        .overflow_y_scrollbar()
                        .child(remote_list),
                ),
        )
        .when_some(rename_bar, |el, b| el.child(b))
        .when_some(chmod_bar, |el, b| el.child(b))
        .when_some(edit_box, |el, ep| el.child(ep))
        .child(transfer_footer)
        .into_any_element()
}

/// Right overlay AI Terminal Error Diagnosis Drawer (host-level `ai_exclude` + tab-bound preview + safe draft fill).
fn render_diagnose_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    let active_tab = ssh.active_tab();
    let active_title = active_tab
        .map(|t| t.title.clone())
        .unwrap_or_else(|| "当前终端".into());
    let active_env = active_tab.map(|t| t.env.as_str()).unwrap_or("dev");
    let active_is_prod = is_prod_env(active_env);
    let host_excluded = ssh.active_host_ai_exclude();
    let effective_excluded = ssh.effective_ai_exclude();
    let provider_hint = app
        .provider_for_role("ssh")
        .map(|p| format!("{} · {}", p.name, p.chat_model))
        .unwrap_or_else(|| "未配置 AI 服务".into());
    let runbook_ctx_count = app
        .knowledge
        .all_docs
        .iter()
        .filter(|d| d.kind == KnowledgeKind::Runbook && !d.ai_exclude)
        .count();

    let prod_banner = if active_is_prod || host_excluded {
        Some(
            h_flex()
                .flex_none()
                .w_full()
                .px(px(16.0))
                .py(px(8.0))
                .gap(px(8.0))
                .items_center()
                .bg(pal.danger_tint)
                .border_b_1()
                .border_color(pal.danger.opacity(0.30))
                .when(active_is_prod, |el| el.child(env_badge("prod", pal).unwrap()))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_1)
                        .child(if host_excluded {
                            "该主机已开启「禁止发给 AI」策略，已硬拦截远程发送"
                        } else {
                            "生产主机发送前请核对下方脱敏预览，或开启仅本机拦截"
                        }),
                ),
        )
    } else {
        None
    };

    let preview_text = if ssh.diagnose_preview.trim().is_empty() {
        "点击「重新抓取」查看脱敏后的终端输出预览".to_string()
    } else {
        ssh.diagnose_preview.clone()
    };

    let mut body = v_flex()
        .w_full()
        .p(px(16.0))
        .gap(px(12.0))
        .child(
            h_flex()
                .w_full()
                .gap(px(8.0))
                .items_center()
                .justify_between()
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(6.0))
                        .items_center()
                        .child(icon_14(
                            if effective_excluded {
                                Icon::EyeOff
                            } else {
                                Icon::ShieldCheck
                            },
                            if effective_excluded {
                                pal.text_2
                            } else {
                                pal.text_3
                            },
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_2)
                                .child(if host_excluded {
                                    "主机级禁止发给 AI（已锁定）"
                                } else {
                                    "仅本机 · 不发给 AI"
                                }),
                        ),
                )
                .child(
                    toggle_switch("ssh-diag-ai-exclude", effective_excluded, pal).on_click(
                        cx.listener(move |this, _, _, cx| {
                            if host_excluded {
                                this.ssh.diagnose_status =
                                    "请在「编辑主机」中关闭主机级隐私开关后再启用远程诊断".into();
                            } else {
                                this.ssh.diagnose_ai_exclude = !this.ssh.diagnose_ai_exclude;
                                if this.ssh.diagnose_ai_exclude {
                                    this.ssh.diagnose_status =
                                        "已开启仅本机保护，不会向远程 AI 发送终端日志".into();
                                } else {
                                    this.ssh.diagnose_status.clear();
                                }
                            }
                            cx.notify();
                        }),
                    ),
                ),
        )
        .child(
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
                                .truncate()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_2)
                                .child(format!("脱敏预览 · {active_title}（末尾 40 行）")),
                        )
                        .child(
                            v3_btn(
                                "ssh-diag-capture",
                                "重新抓取",
                                Some(Icon::Sync),
                                BtnKind::Secondary,
                                false,
                                pal,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ssh.refresh_diagnose_preview();
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    div()
                        .id("ssh-diag-preview-scroll")
                        .w_full()
                        .max_h(px(148.0))
                        .p(px(12.0))
                        .rounded(dim::RAD_ROW)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .overflow_scroll()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(if ssh.diagnose_preview.trim().is_empty() {
                            pal.text_3
                        } else {
                            pal.text_2
                        })
                        .child(preview_text),
                )
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(8.0))
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(12.0))
                                .line_height(px(16.0))
                                .text_color(pal.text_3)
                                .child(format!("参考 {runbook_ctx_count} 篇手册 · 自动脱敏")),
                        )
                        .child(
                            v3_btn(
                                "ssh-diag-run",
                                if ssh.diagnose_busy {
                                    "诊断中"
                                } else if effective_excluded {
                                    "已拦截"
                                } else {
                                    "开始诊断"
                                },
                                Some(Icon::Zap),
                                if effective_excluded || ssh.diagnose_busy {
                                    BtnKind::Secondary
                                } else {
                                    BtnKind::Primary
                                },
                                false,
                                pal,
                            )
                            .when(ssh.diagnose_busy || effective_excluded, |el| el.opacity(0.55))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.ssh_start_ai_diagnose(cx);
                            })),
                        ),
                ),
        );

    if !ssh.diagnose_status.is_empty() {
        body = body.child(
            div()
                .w_full()
                .px(px(12.0))
                .py(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_1)
                .border_1()
                .border_color(pal.line)
                .text_size(px(12.0))
                .line_height(px(18.0))
                .text_color(pal.text_2)
                .child(ssh.diagnose_status.clone()),
        );
    }

    if let Some(res) = &ssh.diagnose_result {
        let mut cmds_col = v_flex().w_full().gap(px(8.0));
        if res.suggested_commands.is_empty() {
            cmds_col = cmds_col.child(
                div()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child("暂无建议排查命令"),
            );
        } else {
            for (i, cmd) in res.suggested_commands.iter().enumerate() {
                let cmd_fill = cmd.clone();
                let risky = !matches!(
                    ssh.safety_guard.check_command(cmd, "prod"),
                    SafetyCheckResult::Safe
                );
                cmds_col = cmds_col.child(
                    v_flex()
                        .w_full()
                        .p(px(12.0))
                        .gap(px(8.0))
                        .rounded(dim::RAD_ROW)
                        .bg(pal.bg_0)
                        .border_1()
                        .border_color(pal.line)
                        .overflow_hidden()
                        .child(
                            div()
                                .id(("ssh-diag-cmd-code", i))
                                .w_full()
                                .overflow_x_scroll()
                                .font_family(mono_font_family())
                                .text_size(px(12.0))
                                .line_height(px(18.0))
                                .text_color(pal.text_1)
                                .child(cmd.clone()),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .gap(px(8.0))
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(px(12.0))
                                        .line_height(px(16.0))
                                        .text_color(if risky { pal.danger } else { pal.text_3 })
                                        .child(if risky {
                                            "高危命令 · 仅填入草稿并强制二次确认"
                                        } else {
                                            "仅填入草稿，不自动执行"
                                        }),
                                )
                                .child(
                                    v3_btn(
                                        ("ssh-diag-fill-cmd", i),
                                        "填入终端",
                                        Some(Icon::PencilLine),
                                        BtnKind::Secondary,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        // Safety redline: ONLY fill Compose Bar as draft, enforce confirm on risky ops!
                                        this.ssh.fill_compose_bar_with_confirm(
                                            &cmd_fill,
                                            "AI 诊断建议",
                                            risky,
                                            window,
                                            cx,
                                        );
                                        cx.notify();
                                    })),
                                ),
                        ),
                );
            }
        }

        let matched_block = if !res.matched_runbooks.is_empty() {
            let mut rb_list = v_flex().w_full().gap(px(4.0));
            for (i, title) in res.matched_runbooks.iter().enumerate() {
                let doc_id = app
                    .knowledge
                    .all_docs
                    .iter()
                    .find(|d| d.title == *title)
                    .map(|d| d.id.clone());
                let mut row = sidebar_row(
                    ("ssh-diag-rb", i),
                    Some(Icon::BookOpen),
                    title.clone(),
                    if doc_id.is_some() {
                        Some(SharedString::from("打开"))
                    } else {
                        None
                    },
                    false,
                    pal,
                );
                if let Some(id) = doc_id {
                    row = row.on_click(cx.listener(move |this, _, window, cx| {
                        this.navigate_to(crate::app::MainSection::KnowledgeSlot, cx);
                        this.knowledge.select_document(&id, window, cx);
                        cx.notify();
                    }));
                }
                rb_list = rb_list.child(row);
            }
            Some(
                v_flex()
                    .w_full()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_2)
                            .child("关联运维手册"),
                    )
                    .child(rb_list),
            )
        } else {
            None
        };

        body = body
            .child(
                v_flex()
                    .w_full()
                    .p(px(12.0))
                    .gap(px(8.0))
                    .rounded(dim::RAD_ROW)
                    .bg(pal.bg_1)
                    .border_1()
                    .border_color(pal.line)
                    .child(
                        div()
                            .text_size(px(13.0))
                            .line_height(px(20.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_1)
                            .child(res.summary.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(20.0))
                            .text_color(pal.text_2)
                            .child(res.root_cause.clone()),
                    ),
            )
            .when_some(matched_block, |el, mb| el.child(mb))
            .child(
                v_flex()
                    .w_full()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.text_2)
                            .child("建议排查命令"),
                    )
                    .child(cmds_col),
            )
            .child(
                h_flex().w_full().justify_end().child(
                    v3_btn(
                        "ssh-diag-save-runbook",
                        "存为运维手册",
                        Some(Icon::BookOpen),
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.ssh_save_diagnose_as_runbook(window, cx);
                    })),
                ),
            );
    }

    v_flex()
        .id("ssh-diagnose-drawer")
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .w(dim::DRAWER_W)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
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
                .child(icon_16(Icon::MessageSquare, pal.text_2))
                .child(
                    div()
                        .flex_none()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child("AI 诊断"),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(provider_hint),
                )
                .child(
                    icon_btn_tip("close-diagnose-drawer", Icon::X, false, "关闭诊断侧栏", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.diagnose_drawer_open = false;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        },
                    )),
                ),
        )
        .when_some(prod_banner, |el, b| el.child(b))
        .child(
            div()
                .id("ssh-diagnose-body-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(body),
        )
        .into_any_element()
}

/// Right-side overlay drawer for Adding / Editing / Deleting an SSH host with full Vault picker,
/// multi-gateway cycling, auth method selection (`VaultPassword`/`VaultKey`/`SshAgent`/`KeyboardInteractive`),
/// strict port validation, and per-host `ai_exclude` privacy guard.
fn render_add_host_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    let editing_id = ssh.editing_host_id.clone();
    let is_editing = editing_id.is_some();
    let confirming_del = editing_id.is_some() && ssh.confirm_delete_host_id == editing_id;

    let mut env_seg = seg_container(pal);
    for (ev, lbl) in [("dev", "开发"), ("staging", "预发"), ("prod", "生产")] {
        let ev_s = ev.to_string();
        env_seg = env_seg.child(
            seg_item(
                SharedString::from(format!("ssh-ne-{ev}")),
                lbl,
                ssh.new_host_env == ev,
                pal,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.ssh.new_host_env = ev_s.clone();
                if ev_s == "prod" {
                    this.ssh.new_host_ai_exclude = true;
                }
                cx.notify();
            })),
        );
    }

    let mut auth_seg = seg_container(pal);
    for (m, lbl, key) in [
        (AuthMethod::VaultPassword, "密码", "pw"),
        (AuthMethod::VaultKey, "私钥", "key"),
        (AuthMethod::SshAgent, "Agent", "agent"),
        (AuthMethod::KeyboardInteractive, "交互", "kbd"),
    ] {
        auth_seg = auth_seg.child(
            seg_item(
                SharedString::from(format!("ssh-auth-{key}")),
                lbl,
                ssh.new_host_auth_method == m,
                pal,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.ssh.new_host_auth_method = m;
                cx.notify();
            })),
        );
    }

    let ssh_vault_secrets: Vec<(String, String)> = app
        .vault_secrets
        .iter()
        .filter(|s| s.scope == SecretScope::Ssh)
        .map(|s| (s.id.clone(), s.label.clone()))
        .collect();

    let current_proj_label = ssh
        .new_host_project_id
        .as_deref()
        .map(|pid| app.project_label_for(pid))
        .unwrap_or_else(|| "未归属".into());

    let current_gw_name = ssh
        .new_host_gateway_id
        .as_deref()
        .and_then(|gid| ssh.store.find_gateway(gid))
        .map(|g| g.name.clone())
        .unwrap_or_else(|| "直连（无网关）".into());
    let gw_on = ssh.new_host_gateway_id.is_some();
    let gw_ids: Vec<String> = ssh.store.gateways.iter().map(|g| g.id.clone()).collect();

    let field_lbl = |text: &'static str| {
        div()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(text)
    };

    let needs_vault_input = matches!(
        ssh.new_host_auth_method,
        AuthMethod::VaultPassword | AuthMethod::VaultKey | AuthMethod::KeyboardInteractive
    );

    v_flex()
        .id("ssh-add-host-drawer")
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .w(dim::DRAWER_W)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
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
                .child(icon_16(Icon::Server, pal.text_2))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(if is_editing { "编辑主机" } else { "添加主机" }),
                )
                .child(
                    icon_btn_tip("ssh-add-close", Icon::X, false, "关闭", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.close_host_drawer(window, cx);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            div()
                .id("ssh-add-host-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(
                    v_flex()
                        .w_full()
                        .p(px(16.0))
                        .gap(px(12.0))
                        .when_some(ssh.host_form_error.clone(), |el, err| {
                            el.child(
                                div()
                                    .w_full()
                                    .px(px(12.0))
                                    .py(px(8.0))
                                    .rounded(dim::RAD_ROW)
                                    .bg(pal.danger_tint)
                                    .border_1()
                                    .border_color(pal.danger.opacity(0.35))
                                    .text_size(px(12.0))
                                    .line_height(px(18.0))
                                    .text_color(pal.danger)
                                    .child(err),
                            )
                        })
                        .child(
                            v_flex()
                                .gap(px(4.0))
                                .child(field_lbl("主机名称"))
                                .child(v3_input_sm(&ssh.new_host_name_input, pal.bg_1, false)),
                        )
                        .child(
                            v_flex()
                                .gap(px(4.0))
                                .child(field_lbl("分组"))
                                .child(v3_input_sm(&ssh.new_host_group_input, pal.bg_1, false)),
                        )
                        .child(
                            v_flex()
                                .gap(px(4.0))
                                .child(field_lbl("环境"))
                                .child(env_seg),
                        )
                        .child({
                            let mut proj_opts = vec![DropdownItem::new(
                                None,
                                "未归属",
                                ssh.new_host_project_id.is_none(),
                            )];
                            for p in &app.config.projects {
                                let sel = ssh
                                    .new_host_project_id
                                    .as_deref()
                                    .is_some_and(|a| a.eq_ignore_ascii_case(&p.id));
                                let mut item = DropdownItem::new(
                                    Some(p.id.clone()),
                                    p.display_name().to_owned(),
                                    sel,
                                )
                                .icon(Icon::Folder);
                                if p.env == EnvironmentLevel::Prod {
                                    item = item.meta("生产");
                                }
                                proj_opts.push(item);
                            }
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap(px(8.0))
                                .child(field_lbl("所属项目"))
                                .child(ui::v3_select(
                                    "ssh-host-proj-dd",
                                    current_proj_label,
                                    proj_opts,
                                    pal,
                                    cx,
                                    |this, chosen, _window, cx| {
                                        this.ssh.new_host_project_id = chosen;
                                        cx.notify();
                                    },
                                ))
                        })
                        .child(
                            v_flex()
                                .gap(px(4.0))
                                .child(field_lbl("主机地址 / IP"))
                                .child(v3_input_sm(&ssh.new_host_addr_input, pal.bg_1, true)),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .gap(px(8.0))
                                .child(
                                    v_flex()
                                        .flex_none()
                                        .w(px(92.0))
                                        .gap(px(4.0))
                                        .child(field_lbl("端口"))
                                        .child(v3_input_sm(
                                            &ssh.new_host_port_input,
                                            pal.bg_1,
                                            true,
                                        )),
                                )
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(4.0))
                                        .child(field_lbl("用户名"))
                                        .child(v3_input_sm(
                                            &ssh.new_host_user_input,
                                            pal.bg_1,
                                            true,
                                        )),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap(px(4.0))
                                .child(field_lbl("认证方式"))
                                .child(auth_seg),
                        )
                        .when(needs_vault_input, |el| {
                            let mut picks = h_flex().w_full().flex_wrap().gap(px(4.0));
                            for (idx, (sid, slabel)) in ssh_vault_secrets.iter().take(6).enumerate()
                            {
                                let sid_cl = sid.clone();
                                picks = picks.child(
                                    chip_btn(("ssh-vault-pick", idx), slabel.clone(), pal)
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.ssh.new_host_secret_id_input.update(
                                                cx,
                                                |i, cx| i.set_value(sid_cl.clone(), window, cx),
                                            );
                                            cx.notify();
                                        })),
                                );
                            }
                            let is_key_auth = ssh.new_host_auth_method == AuthMethod::VaultKey;
                            el.child(
                                v_flex()
                                    .gap(px(6.0))
                                    .child(field_lbl("保险库凭据 ID（或从下方快捷选择）"))
                                    .child(v3_input_sm(
                                        &ssh.new_host_secret_id_input,
                                        pal.bg_1,
                                        true,
                                    ))
                                    .when(!ssh_vault_secrets.is_empty(), |b| b.child(picks))
                                    .when(is_key_auth, |b| {
                                        b.child(
                                            h_flex()
                                                .w_full()
                                                .items_center()
                                                .justify_between()
                                                .child(field_lbl("私钥内容（加密存入保险库，不落明文）"))
                                                .child(
                                                    v3_btn(
                                                        "ssh-import-key-file",
                                                        "从私钥文件导入",
                                                        Some(Icon::FolderOpen),
                                                        BtnKind::Ghost,
                                                        false,
                                                        pal,
                                                    )
                                                    .on_click(cx.listener(|_this, _, window, cx| {
                                                        ui::pick_file_for(
                                                            "选择 SSH 私钥文件 (id_ed25519 / id_rsa / .pem)",
                                                            window,
                                                            cx,
                                                            |this, path, window, cx| {
                                                                match std::fs::read_to_string(&path) {
                                                                    Ok(content) => {
                                                                        this.ssh
                                                                            .new_host_private_key_input
                                                                            .update(cx, |i, cx| {
                                                                                i.set_value(content, window, cx)
                                                                            });
                                                                        this.ssh.host_form_error = None;
                                                                    }
                                                                    Err(e) => {
                                                                        this.ssh.host_form_error = Some(
                                                                            format!("无法读取私钥文件：{e}"),
                                                                        );
                                                                    }
                                                                }
                                                                cx.notify();
                                                            },
                                                        );
                                                    })),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .w_full()
                                                .h(px(92.0))
                                                .overflow_hidden()
                                                .child(v3_textarea(
                                                    &ssh.new_host_private_key_input,
                                                    pal.bg_1,
                                                    true,
                                                )),
                                        )
                                    })
                                    .when(!is_key_auth, |b| {
                                        b.child(field_lbl("直接录入登录密码（加密存入保险库，不落明文）"))
                                            .child(v3_input_sm(
                                                &ssh.new_host_secret_value_input,
                                                pal.bg_1,
                                                true,
                                            ))
                                    }),
                            )
                        })
                        .when(!gw_ids.is_empty(), |el| {
                            let mut gw_opts = vec![DropdownItem::new(
                                None,
                                "直连（不经过网关）",
                                ssh.new_host_gateway_id.is_none(),
                            )];
                            for g in &ssh.store.gateways {
                                let sel = ssh.new_host_gateway_id.as_deref() == Some(g.id.as_str());
                                gw_opts.push(
                                    DropdownItem::new(Some(g.id.clone()), g.name.clone(), sel)
                                        .icon(Icon::Shield)
                                        .meta(format!("{}:{}", g.hostname, g.port)),
                                );
                            }
                            el.child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .pt(px(4.0))
                                    .child(field_lbl("连接路径 / 堡垒机网关"))
                                    .child(ui::v3_select(
                                        "ssh-add-gw-dd",
                                        if gw_on {
                                            current_gw_name
                                        } else {
                                            "直连".into()
                                        },
                                        gw_opts,
                                        pal,
                                        cx,
                                        |this, chosen, _window, cx| {
                                            this.ssh.new_host_gateway_id = chosen;
                                            cx.notify();
                                        },
                                    )),
                            )
                        })
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .pt(px(4.0))
                                .child(
                                    v_flex()
                                        .gap(px(2.0))
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .text_color(pal.text_2)
                                                .child("禁止发给 AI"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(pal.text_3)
                                                .child("开启后禁止将本主机终端日志发往远程 AI 诊断"),
                                        ),
                                )
                                .child(
                                    toggle_switch(
                                        "ssh-host-ai-exclude",
                                        ssh.new_host_ai_exclude,
                                        pal,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.ssh.new_host_ai_exclude =
                                            !this.ssh.new_host_ai_exclude;
                                        cx.notify();
                                    })),
                                ),
                        ),
                ),
        )
        .child(
            h_flex()
                .flex_none()
                .px(px(16.0))
                .py(px(12.0))
                .gap(px(8.0))
                .items_center()
                .border_t_1()
                .border_color(pal.line)
                .when_some(editing_id, |el, eid| {
                    if confirming_del {
                        el.child(
                            v3_btn("ssh-del-host-ok", "确认删除", None, BtnKind::Danger, false, pal)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.ssh.delete_host_by_id(&eid, window, cx);
                                    cx.notify();
                                })),
                        )
                    } else {
                        el.child(
                            v3_btn("ssh-del-host", "删除", Some(Icon::Trash), BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ssh.confirm_delete_host_id = Some(eid.clone());
                                    cx.notify();
                                })),
                        )
                    }
                })
                .child(div().flex_1())
                .child(
                    v3_btn("ssh-add-cancel", "取消", None, BtnKind::Ghost, false, pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.ssh.close_host_drawer(window, cx);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    v3_btn(
                        "ssh-save-host",
                        if is_editing { "保存修改" } else { "保存主机" },
                        None,
                        BtnKind::Primary,
                        false,
                        pal,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.ssh_save_host_from_form(window, cx);
                        cx.notify();
                    })),
                ),
        )
        .into_any_element()
}

/// Right-side overlay drawer for launching an SSH / 4A bastion session from a Portal URI.
fn render_portal_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    v_flex()
        .id("ssh-portal-drawer")
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .w(dim::DRAWER_W)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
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
                .child(icon_16(Icon::Link, pal.text_2))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child("从链接连接 4A"),
                )
                .child(
                    icon_btn_tip("ssh-portal-close", Icon::X, false, "关闭", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.close_portal_drawer(window, cx);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            v_flex()
                .flex_1()
                .p(px(16.0))
                .gap(px(12.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_3)
                        .child("支持 ssh://、ugate:// 与 xshell:// 一次性会话链接，口令仅保留在内存，绝不落盘。"),
                )
                .child(v3_input_sm(&ssh.portal_uri_input, pal.bg_1, true))
                .when_some(ssh.portal_error.clone(), |el, err| {
                    el.child(
                        div()
                            .w_full()
                            .px(px(12.0))
                            .py(px(8.0))
                            .rounded(dim::RAD_ROW)
                            .bg(pal.danger_tint)
                            .border_1()
                            .border_color(pal.danger.opacity(0.35))
                            .text_size(px(12.0))
                            .line_height(px(18.0))
                            .text_color(pal.danger)
                            .child(err),
                    )
                }),
        )
        .child(
            h_flex()
                .flex_none()
                .px(px(16.0))
                .py(px(12.0))
                .gap(px(8.0))
                .justify_end()
                .border_t_1()
                .border_color(pal.line)
                .child(
                    v3_btn("ssh-portal-cancel", "取消", None, BtnKind::Ghost, false, pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.ssh.close_portal_drawer(window, cx);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    v3_btn("ssh-portal-go", "连接", None, BtnKind::Primary, false, pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            let vault = this.vault.clone();
                            let wake = this.wake_notify.clone();
                            if this.ssh.handle_portal_uri_launch(vault, wake, window, cx) {
                                this.ssh.close_portal_drawer(window, cx);
                            }
                            cx.notify();
                        }),
                    ),
                ),
        )
        .into_any_element()
}

/// Right-side overlay drawer for inspecting / editing / creating a 4A Bastion Gateway.
fn render_gateway_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    let is_new = ssh.gateway_drawer_id.as_deref() == Some("__new__");
    let field_lbl = |text: &'static str| {
        div()
            .text_size(px(12.0))
            .line_height(px(16.0))
            .text_color(pal.text_3)
            .child(text)
    };
    v_flex()
        .id("ssh-gateway-drawer")
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .w(dim::DRAWER_W)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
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
                .child(icon_16(Icon::Shield, pal.text_2))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(if is_new { "新建堡垒机网关" } else { "编辑堡垒机网关" }),
                )
                .child(
                    icon_btn_tip("ssh-gw-close", Icon::X, false, "关闭", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.gateway_drawer_id = None;
                            this.ssh.gw_form_error = None;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            div()
                .id("ssh-gw-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(
                    v_flex()
                        .w_full()
                        .p(px(16.0))
                        .gap(px(12.0))
                        .when_some(ssh.gw_form_error.clone(), |el, err| {
                            el.child(
                                div()
                                    .w_full()
                                    .px(px(12.0))
                                    .py(px(8.0))
                                    .rounded(dim::RAD_ROW)
                                    .bg(pal.danger_tint)
                                    .text_size(px(12.0))
                                    .text_color(pal.danger)
                                    .child(err),
                            )
                        })
                        .child(
                            v_flex()
                                .gap(px(4.0))
                                .child(field_lbl("网关名称"))
                                .child(v3_input_sm(&ssh.gw_name_input, pal.bg_1, false)),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .gap(px(8.0))
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(4.0))
                                        .child(field_lbl("网关地址"))
                                        .child(v3_input_sm(&ssh.gw_host_input, pal.bg_1, true)),
                                )
                                .child(
                                    v_flex()
                                        .flex_none()
                                        .w(px(88.0))
                                        .gap(px(4.0))
                                        .child(field_lbl("端口"))
                                        .child(v3_input_sm(&ssh.gw_port_input, pal.bg_1, true)),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap(px(4.0))
                                .child(field_lbl("账号模板"))
                                .child(v3_input_sm(&ssh.gw_tpl_input, pal.bg_1, true)),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .child(field_lbl("兼容老旧堡垒机加密算法"))
                                .child(
                                    toggle_switch("ssh-gw-legacy", ssh.gw_legacy_algos, pal)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.ssh.gw_legacy_algos = !this.ssh.gw_legacy_algos;
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .child(field_lbl("自动静默后台状态检测（防审计干扰）"))
                                .child(
                                    toggle_switch("ssh-gw-probe", ssh.gw_disable_probe, pal)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.ssh.gw_disable_probe = !this.ssh.gw_disable_probe;
                                            cx.notify();
                                        })),
                                ),
                        ),
                ),
        )
        .child({
            let edit_gw_id = ssh.gateway_drawer_id.clone().filter(|id| id != "__new__");
            let confirming_del = edit_gw_id.is_some() && ssh.confirm_delete_gw_id == edit_gw_id;
            h_flex()
                .flex_none()
                .px(px(16.0))
                .py(px(12.0))
                .gap(px(8.0))
                .items_center()
                .border_t_1()
                .border_color(pal.line)
                .when_some(edit_gw_id, |el, gid| {
                    if confirming_del {
                        el.child(
                            v3_btn("ssh-gw-del-ok", "确认删除", Some(Icon::Trash), BtnKind::Danger, false, pal)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.ssh.delete_gateway_by_id(&gid);
                                    window.focus(&this.ssh.canvas_focus);
                                    cx.notify();
                                })),
                        )
                    } else {
                        el.child(
                            v3_btn("ssh-gw-del", "删除网关", Some(Icon::Trash), BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.ssh.confirm_delete_gw_id = Some(gid.clone());
                                    cx.notify();
                                })),
                        )
                    }
                })
                .child(div().flex_1())
                .child(
                    v3_btn("ssh-gw-cancel", "取消", None, BtnKind::Ghost, false, pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.ssh.gateway_drawer_id = None;
                            this.ssh.confirm_delete_gw_id = None;
                            this.ssh.gw_form_error = None;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    v3_btn("ssh-gw-save", "保存网关", None, BtnKind::Primary, false, pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.ssh.save_gateway_from_form(window, cx);
                            cx.notify();
                        }),
                    ),
                )
        })
        .into_any_element()
}

/// Two-step `~/.ssh/config` import preview confirmation drawer.
fn render_import_preview_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let hosts = app.ssh.pending_import_hosts.as_deref().unwrap_or(&[]);
    let jump_count = hosts.iter().filter(|h| h.proxy_jump.is_some()).count();
    let mut list = v_flex().w_full().p(px(16.0)).gap(px(8.0));
    if jump_count > 0 {
        list = list.child(
            div()
                .w_full()
                .px(px(12.0))
                .py(px(8.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_1)
                .border_1()
                .border_color(pal.accent_border)
                .text_size(px(12.0))
                .line_height(px(18.0))
                .text_color(pal.text_2)
                .child(format!(
                    "其中 {jump_count} 台主机包含跳板机设置（ProxyJump），导入后需编辑并关联对应网关后方可连接，绝不绕过跳板直连。"
                )),
        );
    }
    for (idx, h) in hosts.iter().enumerate() {
        let sub = if let Some(pj) = &h.proxy_jump {
            format!("{}@{}:{} · 跳板 {pj}", h.username, h.hostname, h.port)
        } else {
            format!("{}@{}:{}", h.username, h.hostname, h.port)
        };
        list = list.child(
            v_flex()
                .id(("ssh-imp-item", idx))
                .w_full()
                .px(px(12.0))
                .py(px(8.0))
                .gap(px(2.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_1)
                .border_1()
                .border_color(pal.line)
                .child(
                    h_flex()
                        .gap(px(6.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .truncate()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pal.text_1)
                                .child(h.name.clone()),
                        )
                        .when_some(env_badge(&h.env, pal), |el, b| el.child(b)),
                )
                .child(
                    div()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .text_color(pal.text_3)
                        .truncate()
                        .child(sub),
                ),
        );
    }

    v_flex()
        .id("ssh-import-drawer")
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .w(dim::DRAWER_W)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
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
                .child(icon_16(Icon::Download, pal.text_2))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child(format!("确认导入 {} 台主机", hosts.len())),
                )
                .child(
                    icon_btn_tip("ssh-imp-close", Icon::X, false, "关闭", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.pending_import_hosts = None;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            div()
                .id("ssh-imp-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(list),
        )
        .child(
            h_flex()
                .flex_none()
                .px(px(16.0))
                .py(px(12.0))
                .gap(px(8.0))
                .justify_end()
                .border_t_1()
                .border_color(pal.line)
                .child(
                    v3_btn("ssh-imp-cancel", "取消", None, BtnKind::Ghost, false, pal).on_click(
                        cx.listener(|this, _, window, cx| {
                            this.ssh.pending_import_hosts = None;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    v3_btn("ssh-imp-confirm", "确认导入", None, BtnKind::Primary, false, pal)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.ssh.confirm_import_ssh_config(window);
                            cx.notify();
                        })),
                ),
        )
        .into_any_element()
}

/// Right-side overlay drawer for Server Status Metrics, Local Port Forwarding (`TunnelBroker`), and Session Log inspection.
fn render_tools_drawer(
    app: &AtelierApp,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let ssh = &app.ssh;
    let active = ssh.active_tab();
    let mut body = v_flex().w_full().p(px(16.0)).gap(px(16.0));

    // 1. Server metrics section
    let metrics_card = if let Some(tab) = active {
        match &tab.monitor_policy {
            Ok(()) => {
                let m = &tab.metrics;
                v_flex()
                    .w_full()
                    .p(px(12.0))
                    .gap(px(8.0))
                    .rounded(dim::RAD_ROW)
                    .bg(pal.bg_1)
                    .border_1()
                    .border_color(pal.line)
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.text_1)
                                    .child("主机状态"),
                            )
                            .child(
                                v3_btn("ssh-tools-probe", "立即刷新", Some(Icon::Sync), BtnKind::Secondary, false, pal)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.ssh.trigger_monitor_probe();
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap(px(12.0))
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .text_color(pal.text_2)
                            .child(format!("CPU {:.1}%", m.cpu_pct))
                            .child(format!("内存 {}/{} MB", m.mem_used_mb, m.mem_total_mb))
                            .child(format!("磁盘 {:.0}%", m.disk_root_pct)),
                    )
                    .child(
                        div()
                            .font_family(mono_font_family())
                            .text_size(px(11.0))
                            .text_color(pal.text_3)
                            .child(format!(
                                "网络 接收 {} · 发送 {}",
                                format_bytes_human(m.net_rx_bytes),
                                format_bytes_human(m.net_tx_bytes)
                            )),
                    )
            }
            Err(reason) => v_flex()
                .w_full()
                .p(px(12.0))
                .gap(px(4.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_1)
                .border_1()
                .border_color(pal.line)
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child("主机状态"),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(18.0))
                        .text_color(pal.text_3)
                        .child(reason.clone()),
                ),
        }
    } else {
        div()
            .text_size(px(12.0))
            .text_color(pal.text_3)
            .child("当前无活跃会话")
    };
    body = body.child(metrics_card);

    // 2. Local TCP Port Forwarding (TunnelBroker)
    let mut tunnel_box = v_flex()
        .w_full()
        .p(px(12.0))
        .gap(px(8.0))
        .rounded(dim::RAD_ROW)
        .bg(pal.bg_1)
        .border_1()
        .border_color(pal.line)
        .child(
            div()
                .text_size(px(12.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(pal.text_1)
                .child("本地端口转发（隧道）"),
        )
        .child(
            h_flex()
                .w_full()
                .gap(px(6.0))
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(v3_input_sm(&ssh.tunnel_rhost_input, pal.bg_0, true)),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(72.0))
                        .child(v3_input_sm(&ssh.tunnel_rport_input, pal.bg_0, true)),
                )
                .child(
                    v3_btn("ssh-open-tunnel", "建立", None, BtnKind::Primary, false, pal).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.ssh.open_tunnel_from_form(cx);
                            cx.notify();
                        }),
                    ),
                ),
        );

    if let Some(tab) = active {
        if tab.active_tunnels.is_empty() {
            tunnel_box = tunnel_box.child(
                div()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child("暂无活跃转发隧道"),
            );
        } else {
            for (i, t) in tab.active_tunnels.iter().enumerate() {
                let tid = t.tunnel_id.clone();
                let bind = t.local_bind.clone();
                tunnel_box = tunnel_box.child(
                    h_flex()
                        .id(("ssh-tun", i))
                        .w_full()
                        .gap(px(6.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono_font_family())
                                .text_size(px(11.0))
                                .text_color(pal.text_2)
                                .child(format!(
                                    "{} → {}:{}",
                                    t.local_bind, t.remote_host, t.remote_port
                                )),
                        )
                        .child(
                            icon_btn_tip(("ssh-tun-cp", i), Icon::Copy, false, "复制本地转发地址", None, pal).on_click(
                                cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(bind.clone()));
                                    this.ssh.status_msg = format!("已复制本地端口 {bind}");
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(
                            icon_btn_tip(("ssh-tun-x", i), Icon::X, false, "停止此端口转发", None, pal).on_click(
                                cx.listener(move |this, _, _, cx| {
                                    this.ssh.close_tunnel(tid.clone());
                                    cx.notify();
                                }),
                            ),
                        ),
                );
            }
        }
    }
    body = body.child(tunnel_box);

    // 3. Session Fingerprint & Audit Log viewer
    if let Some(tab) = active {
        let mut info_box = v_flex()
            .w_full()
            .p(px(12.0))
            .gap(px(8.0))
            .rounded(dim::RAD_ROW)
            .bg(pal.bg_1)
            .border_1()
            .border_color(pal.line)
            .child(
                div()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(pal.text_1)
                    .child("指纹与会话日志"),
            );
        if let Some(fp) = &tab.fingerprint {
            info_box = info_box.child(
                div()
                    .font_family(mono_font_family())
                    .text_size(px(11.0))
                    .text_color(pal.text_3)
                    .child(format!("指纹：{fp}")),
            );
        }
        if let Some(lp) = &tab.log_path {
            let lp_str = lp.display().to_string();
            let lp_copy = lp_str.clone();
            let tail = std::fs::read_to_string(lp)
                .ok()
                .map(|txt| {
                    let ls: Vec<&str> = txt.lines().collect();
                    let start = ls.len().saturating_sub(20);
                    ls[start..].join("\n")
                })
                .unwrap_or_default();
            info_box = info_box
                .child(
                    h_flex()
                        .w_full()
                        .gap(px(6.0))
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono_font_family())
                                .text_size(px(11.0))
                                .text_color(pal.text_2)
                                .child(lp_str),
                        )
                        .child(
                            v3_btn("ssh-log-copy", "复制路径", Some(Icon::Copy), BtnKind::Ghost, false, pal)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(lp_copy.clone()));
                                    this.ssh.status_msg = "已复制会话日志路径".into();
                                    cx.notify();
                                })),
                        ),
                )
                .when(!tail.is_empty(), |el| {
                    el.child(
                        div()
                            .id("ssh-log-tail-scroll")
                            .w_full()
                            .max_h(px(160.0))
                            .p(px(8.0))
                            .rounded(dim::RAD_ROW)
                            .bg(pal.bg_0)
                            .overflow_scroll()
                            .font_family(mono_font_family())
                            .text_size(px(11.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .child(tail),
                    )
                });
        } else {
            info_box = info_box.child(
                div()
                    .text_size(px(12.0))
                    .text_color(pal.text_3)
                    .child("当前会话未启用自动落盘日志"),
            );
        }
        body = body.child(info_box);
    }

    v_flex()
        .id("ssh-tools-drawer")
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .w(dim::DRAWER_W)
        .max_w_full()
        .bg(pal.bg_2)
        .border_l_1()
        .border_color(pal.line)
        .shadow_lg()
        .overflow_hidden()
        .occlude()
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
                .child(icon_16(Icon::Activity, pal.text_2))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.text_1)
                        .child("主机状态、隧道与日志"),
                )
                .child(
                    icon_btn_tip("ssh-tools-close", Icon::X, false, "关闭", None, pal).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.ssh.tools_drawer_open = false;
                            window.focus(&this.ssh.canvas_focus);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            div()
                .id("ssh-tools-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scrollbar()
                .child(body),
        )
        .into_any_element()
}

/// Converts a monospace visual column (CJK double-width aware) into a UTF-8 byte index on `line`.
fn visual_col_to_byte_idx(line: &str, target_col: usize) -> usize {
    let mut col = 0usize;
    for (idx, ch) in line.char_indices() {
        if col >= target_col {
            return idx;
        }
        col += char_display_width(ch);
    }
    line.len()
}

/// Finds the visual-column `(start, end)` of the word/token (IP, path, identifier, or CJK run) at `col`.
fn word_col_range_at(line: &str, col: usize) -> (usize, usize) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum WordClass {
        Whitespace,
        NonAsciiWord,
        AsciiToken,
        Punctuation,
    }
    let classify = |c: char| -> WordClass {
        if c.is_whitespace() {
            WordClass::Whitespace
        } else if !c.is_ascii() && c.is_alphanumeric() {
            WordClass::NonAsciiWord
        } else if c.is_ascii_alphanumeric()
            || matches!(
                c,
                '_' | '-' | '.' | '/' | ':' | '@' | '~' | '+' | '='
            )
        {
            WordClass::AsciiToken
        } else {
            WordClass::Punctuation
        }
    };
    let mut chars_with_col: Vec<(usize, usize, char)> = Vec::new();
    let mut cur = 0usize;
    for ch in line.chars() {
        let w = char_display_width(ch);
        chars_with_col.push((cur, cur + w, ch));
        cur += w;
    }
    if chars_with_col.is_empty() {
        return (0, 0);
    }
    let hit = chars_with_col
        .iter()
        .position(|&(s, e, _)| col >= s && col < e)
        .unwrap_or(chars_with_col.len() - 1);
    let target_class = classify(chars_with_col[hit].2);
    let mut lo = hit;
    while lo > 0 && classify(chars_with_col[lo - 1].2) == target_class {
        lo -= 1;
    }
    let mut hi = hit;
    while hi + 1 < chars_with_col.len()
        && classify(chars_with_col[hi + 1].2) == target_class
    {
        hi += 1;
    }
    (chars_with_col[lo].0, chars_with_col[hi].1)
}

/// Overlays a selection background wash onto existing `StyledText` highlight runs without
/// dropping syntax/ANSI foreground colors, preserving GPUI's sorted non-overlapping run contract.
fn overlay_selection_highlight(
    runs: &mut Vec<(std::ops::Range<usize>, HighlightStyle)>,
    segment: &str,
    segment_base_byte: usize,
    sel_start_byte: usize,
    sel_end_byte: usize,
    sel_bg: Hsla,
) {
    let seg_end = segment_base_byte + segment.len();
    let ov_s = sel_start_byte.max(segment_base_byte);
    let ov_e = sel_end_byte.min(seg_end);
    if ov_s >= ov_e {
        return;
    }
    let local_s = ov_s - segment_base_byte;
    let local_e = ov_e - segment_base_byte;
    if !segment.is_char_boundary(local_s) || !segment.is_char_boundary(local_e) {
        return;
    }

    // Collect split points and rebuild clean non-overlapping runs.
    let mut pts: Vec<usize> = vec![0, segment.len(), local_s, local_e];
    for (r, _) in runs.iter() {
        if r.start <= segment.len() {
            pts.push(r.start);
        }
        if r.end <= segment.len() {
            pts.push(r.end);
        }
    }
    pts.sort_unstable();
    pts.dedup();

    let old = std::mem::take(runs);
    for w in pts.windows(2) {
        let (a, b) = (w[0], w[1]);
        if a >= b {
            continue;
        }
        let mut style = old
            .iter()
            .find(|(r, _)| r.start <= a && r.end >= b)
            .map(|(_, s)| *s)
            .unwrap_or_default();
        let in_sel = a >= local_s && b <= local_e;
        if in_sel {
            style.background_color = Some(sel_bg);
        }
        if in_sel || style != HighlightStyle::default() {
            runs.push((a..b, style));
        }
    }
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

    #[::core::prelude::v1::test]
    fn terminal_search_matches_case_insensitively_and_computes_scroll_offset() {
        let lines: Vec<String> = vec![
            "2026-12-07 INFO booting nginx".into(),
            "2026-12-07 ERROR 502 Bad Gateway".into(),
            "worker process exited".into(),
            "error: upstream timed out".into(),
            "healthy again".into(),
            "".into(),
        ];
        assert!(find_terminal_matching_lines(&lines, "").is_empty());
        assert!(find_terminal_matching_lines(&lines, "   ").is_empty());
        assert_eq!(find_terminal_matching_lines(&lines, "ERROR"), vec![1, 3]);
        assert_eq!(find_terminal_matching_lines(&lines, "502"), vec![1]);

        // Scroll offset for a match in history (100 history + 26 screen = 126 total)
        assert_eq!(scroll_offset_for_line(126, 26, 100, 120), 0);
        assert_eq!(scroll_offset_for_line(126, 26, 100, 50), 62);
        assert_eq!(scroll_offset_for_line(126, 26, 100, 0), 100);

        // Plain-text output collector trims trailing empty terminal rows
        let copied = collect_terminal_output_text(&lines);
        assert_eq!(copied.lines().count(), 5);
        assert!(copied.ends_with("healthy again"));
    }

    #[::core::prelude::v1::test]
    fn capture_sanitized_terminal_tail_caps_lines_and_redacts_secrets() {
        let mut lines: Vec<String> = (1..=60).map(|i| format!("log line #{i}")).collect();
        lines.push("\x1b[31mERROR\x1b[0m DB_PASSWORD=ProdSecret999 token=sk-abcdefghijklmnop123456".into());
        lines.push("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_value_xyz".into());
        lines.push("url=postgres://ops:SecretPgPass@10.0.0.8:5432/prod".into());
        lines.push(String::new());
        lines.push("   ".into());

        let preview = capture_sanitized_terminal_tail(&lines, 40);
        assert_eq!(preview.lines().count(), 40);
        assert!(!preview.contains("log line #1\n"));
        assert!(preview.contains("log line #24"));
        assert!(!preview.contains("\x1b["));
        for secret in [
            "ProdSecret999",
            "sk-abcdefghijklmnop123456",
            "eyJhbGciOiJIUzI1NiJ9",
            "SecretPgPass",
        ] {
            assert!(
                !preview.contains(secret),
                "secret {secret} leaked into diagnose preview:\n{preview}"
            );
        }
        assert!(preview.contains("[REDACTED]"));
        assert!(preview.contains("postgres://ops:[REDACTED]@10.0.0.8:5432/prod"));
    }

    #[::core::prelude::v1::test]
    fn scrollback_extraction_and_sftp_path_helpers_behave_accurately() {
        let prev = vec![
            "line-1".into(),
            "line-2".into(),
            "line-3".into(),
            "line-4".into(),
        ];
        let curr = vec![
            "line-3".into(),
            "line-4".into(),
            "line-5".into(),
            "line-6".into(),
        ];
        assert_eq!(
            extract_scrolled_off_lines(&prev, &curr),
            vec!["line-1".to_string(), "line-2".to_string()]
        );
        // No scroll when identical
        assert!(extract_scrolled_off_lines(&curr, &curr).is_empty());

        // SFTP remote path helpers
        assert_eq!(join_remote_path("/", "nginx.conf"), "/nginx.conf");
        assert_eq!(join_remote_path("/etc/nginx", "conf.d"), "/etc/nginx/conf.d");
        assert_eq!(join_remote_path("/etc/nginx/", "conf.d"), "/etc/nginx/conf.d");
        assert_eq!(join_remote_path("/etc/nginx", "/tmp/a.log"), "/tmp/a.log");
        assert_eq!(parent_remote_path("/etc/nginx/conf.d"), "/etc/nginx");
        assert_eq!(parent_remote_path("/nginx.conf"), "/");
    }

    #[::core::prelude::v1::test]
    fn utf8_stream_decoder_reassembles_split_cjk_bytes_and_tofu_parser_works() {
        let mut pending = Vec::new();
        let bytes = "中文日志输出正常".as_bytes();
        let mut rebuilt = String::new();
        // Feed 2 bytes at a time so every 3-byte Chinese character splits across chunks!
        for chunk in bytes.chunks(2) {
            rebuilt.push_str(&decode_utf8_stream(&mut pending, chunk));
        }
        assert!(pending.is_empty());
        assert_eq!(rebuilt, "中文日志输出正常");

        // CJK visual-column cursor split
        let (pre, under, suf, pad) = split_line_at_visual_col("中文ab", 2);
        assert_eq!(pre, "中");
        assert_eq!(under.as_deref(), Some("文"));
        assert_eq!(suf, "ab");
        assert_eq!(pad, 0);

        // TOFU unknown & mismatch error parsing
        let host = SshAssetStore::starter_assets().hosts[0].clone();
        let unk = parse_tofu_error(
            "s1",
            &host,
            "SSH handshake: HOST_KEY_UNKNOWN|10.0.0.1:22|SHA256:abcdef123456",
        )
        .unwrap();
        assert!(!unk.is_mismatch);
        assert_eq!(unk.host_port, "10.0.0.1:22");
        assert_eq!(unk.observed_fingerprint, "SHA256:abcdef123456");

        let mis = parse_tofu_error(
            "s1",
            &host,
            "HOST_KEY_MISMATCH|10.0.0.1:22|SHA256:oldfp|SHA256:newfp",
        )
        .unwrap();
        assert!(mis.is_mismatch);
        assert_eq!(mis.expected_fingerprint.as_deref(), Some("SHA256:oldfp"));
        assert_eq!(mis.observed_fingerprint, "SHA256:newfp");

        // Ensure anyhow wrapped error chains formatted with `{:#}` still parse TOFU challenges
        let wrapped = anyhow::anyhow!("HOST_KEY_UNKNOWN|192.168.1.58:22|SHA256:xyz789")
            .context("SSH TCP/handshake connect to 192.168.1.58:22");
        let parsed_chain = parse_tofu_error("s2", &host, &format!("{wrapped:#}")).unwrap();
        assert!(!parsed_chain.is_mismatch);
        assert_eq!(parsed_chain.host_port, "192.168.1.58:22");
        assert_eq!(parsed_chain.observed_fingerprint, "SHA256:xyz789");
    }

    #[::core::prelude::v1::test]
    fn canvas_keystroke_translation_handles_ctrl_arrows_and_text() {
        let ctrl_c = Keystroke::parse("ctrl-c").unwrap();
        assert_eq!(keystroke_to_pty_sequence(&ctrl_c).as_deref(), Some("\x03"));
        let up = Keystroke::parse("up").unwrap();
        assert_eq!(keystroke_to_pty_sequence(&up).as_deref(), Some("\x1b[A"));
        assert_eq!(
            keystroke_to_pty_sequence_with_mode(&up, true).as_deref(),
            Some("\x1bOA")
        );
        let home = Keystroke::parse("home").unwrap();
        assert_eq!(
            keystroke_to_pty_sequence_with_mode(&home, true).as_deref(),
            Some("\x1bOH")
        );
        let ctrl_left = Keystroke::parse("ctrl-left").unwrap();
        assert_eq!(
            keystroke_to_pty_sequence_with_mode(&ctrl_left, true).as_deref(),
            Some("\x1b[1;5D")
        );
        let alt_right = Keystroke::parse("alt-right").unwrap();
        assert_eq!(
            keystroke_to_pty_sequence_with_mode(&alt_right, false).as_deref(),
            Some("\x1b[1;3C")
        );
        let alt_bs = Keystroke::parse("alt-backspace").unwrap();
        assert_eq!(
            keystroke_to_pty_sequence(&alt_bs).as_deref(),
            Some("\x1b\x7f")
        );
        // macOS Option+b produces `∫` in key_char; Meta encoding must send `\x1bb`.
        let mac_opt_b = Keystroke {
            modifiers: Modifiers {
                alt: true,
                ..Default::default()
            },
            key: "b".into(),
            key_char: Some("∫".into()),
        };
        assert_eq!(
            keystroke_to_pty_sequence(&mac_opt_b).as_deref(),
            Some("\x1bb")
        );
        let enter = Keystroke::parse("enter").unwrap();
        assert_eq!(keystroke_to_pty_sequence(&enter).as_deref(), Some("\r"));
        let bs = Keystroke::parse("backspace").unwrap();
        assert_eq!(keystroke_to_pty_sequence(&bs).as_deref(), Some("\x7f"));
        let tab = Keystroke::parse("tab").unwrap();
        assert_eq!(keystroke_to_pty_sequence(&tab).as_deref(), Some("\t"));
        let shift_tab = Keystroke::parse("shift-tab").unwrap();
        assert_eq!(
            keystroke_to_pty_sequence(&shift_tab).as_deref(),
            Some("\x1b[Z")
        );
        let f1 = Keystroke::parse("f1").unwrap();
        assert_eq!(keystroke_to_pty_sequence(&f1).as_deref(), Some("\x1bOP"));
        let f5 = Keystroke::parse("f5").unwrap();
        assert_eq!(keystroke_to_pty_sequence(&f5).as_deref(), Some("\x1b[15~"));

        // Verify ANSI span slicing across cursor byte offsets (including CJK boundaries).
        let spans = vec![
            TermSpan {
                text: "中文 ".into(),
                fg: TermColor::Blue,
                bg: TermColor::Default,
                bold: true,
                dim: false,
                inverse: false,
                underline: false,
            },
            TermSpan {
                text: "ls".into(),
                fg: TermColor::Green,
                bg: TermColor::Default,
                bold: false,
                dim: false,
                inverse: false,
                underline: false,
            },
            TermSpan {
                text: " -la".into(),
                fg: TermColor::BrightBlack,
                bg: TermColor::Default,
                bold: false,
                dim: true,
                inverse: false,
                underline: false,
            },
        ];
        // "中文 " is 7 bytes, "ls" is 2 bytes (7..9), " -la" is 4 bytes (9..13).
        let prefix = slice_term_spans(&spans, 0..8);
        assert_eq!(prefix.len(), 2);
        assert_eq!(prefix[0].text, "中文 ");
        assert_eq!(prefix[1].text, "l");
        assert_eq!(prefix[1].fg, TermColor::Green);

        let suffix = slice_term_spans(&spans, 9..13);
        assert_eq!(suffix.len(), 1);
        assert_eq!(suffix[0].text, " -la");
        assert_eq!(suffix[0].fg, TermColor::BrightBlack);
        assert!(suffix[0].dim);
    }

    #[::core::prelude::v1::test]
    fn terminal_selection_word_and_visual_col_helpers_handle_ascii_and_cjk() {
        let line = "root@prod:中文 /var/log/nginx.log";
        // "root@prod:" is cols 0..10, "中文" is cols 10..14 (2 cols each), " " is col 14, "/var/log/nginx.log" is cols 15..33
        assert_eq!(visual_col_to_byte_idx(line, 0), 0);
        assert_eq!(visual_col_to_byte_idx(line, 10), "root@prod:".len());
        assert_eq!(visual_col_to_byte_idx(line, 12), "root@prod:中".len());
        assert_eq!(visual_col_to_byte_idx(line, 14), "root@prod:中文".len());

        let (ws, we) = word_col_range_at(line, 18);
        let b_start = visual_col_to_byte_idx(line, ws);
        let b_end = visual_col_to_byte_idx(line, we);
        assert_eq!(&line[b_start..b_end], "/var/log/nginx.log");

        let (cs, ce) = word_col_range_at(line, 11);
        let cb_start = visual_col_to_byte_idx(line, cs);
        let cb_end = visual_col_to_byte_idx(line, ce);
        assert_eq!(&line[cb_start..cb_end], "中文");
    }
}
