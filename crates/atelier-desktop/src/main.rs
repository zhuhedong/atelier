//! `atelier-desktop` — Production GPUI (0.2.2 + gpui-component 0.5.1) Microkernel Host Shell.
//!
//! Honors ADR-001 (GPUI accepted), RFC-01..06, and Atelier Design System v3 (`docs/design/`).

mod app;
mod brand;
mod icons;
mod theme;
mod ui;
mod views;

use app::{
    AtelierApp, CloseActiveTab, CloseOverlay, DbCompletionApply, DbCompletionDismiss,
    DbCompletionNext, DbCompletionPrev, DbRunSql, DevToolRun, KnowledgeFindInDoc,
    KnowledgeToggleBold, NextTab, OpenSettings, PaletteMoveDown, PaletteMoveUp, PrevTab,
    RdpCanvasShiftTab, RdpCanvasTab, SaveDocument, SshCanvasShiftTab, SshCanvasTab,
    SshComposeSend, SshHistoryNext, SshHistoryPrev, SshSearch, ToggleCommandPalette,
    ToggleSidebar, ToggleSplit,
};
use atelier_host_core::{AppPaths, HostConfig, HostEngine};
use gpui::*;
use gpui_component::Root;
use std::sync::Arc;
use tokio::sync::Notify;

fn main() {
    mod_rdp::ensure_rustls_crypto_provider();
    let paths = AppPaths::resolve();
    let _ = paths.ensure_dirs();
    let config = HostConfig::load_or_default(&paths.config_path);

    let engine = HostEngine::start();
    let wake_notify = Arc::new(Notify::new());
    let wake_for_cb = wake_notify.clone();
    engine.set_wake_callback(Arc::new(move || {
        wake_for_cb.notify_waiters();
    }));

    let dark_mode = config.dark_mode;
    let engine_run = engine.clone();

    Application::new()
        .with_assets(icons::AtelierAssets)
        .run(move |cx| {
            gpui_component::init(cx);
            brand::apply_dock_icon();
            theme::apply_atelier_theme(dark_mode, None, cx);

            // RFC-06 Terminal Passthrough compliant shortcuts:
            // macOS uses Cmd combinations; Windows/Linux uses Ctrl+Shift to avoid hijacking terminal Ctrl+K / Ctrl+B / Ctrl+F / Ctrl+W.
            #[cfg(target_os = "macos")]
            let (
                palette_key,
                sidebar_key,
                split_key,
                settings_key,
                save_key,
                close_tab_key,
                ssh_send_key,
                find_key,
                bold_key,
            ) = (
                "cmd-k",
                "cmd-b",
                "cmd-\\",
                "cmd-,",
                "cmd-s",
                "cmd-w",
                "cmd-enter",
                "cmd-f",
                "cmd-b",
            );
            #[cfg(not(target_os = "macos"))]
            let (
                palette_key,
                sidebar_key,
                split_key,
                settings_key,
                save_key,
                close_tab_key,
                ssh_send_key,
                find_key,
                bold_key,
            ) = (
                "ctrl-shift-k",
                "ctrl-shift-b",
                "ctrl-shift-\\",
                "ctrl-,",
                "ctrl-s",
                "ctrl-shift-w",
                "ctrl-enter",
                "ctrl-shift-f",
                "ctrl-b",
            );

            cx.bind_keys([
                // Scoped to AtelierShell so independent RDP windows never lose shortcuts to the host shell.
                KeyBinding::new(palette_key, ToggleCommandPalette, Some("AtelierShell")),
                KeyBinding::new(sidebar_key, ToggleSidebar, Some("AtelierShell")),
                KeyBinding::new(split_key, ToggleSplit, Some("AtelierShell")),
                KeyBinding::new(settings_key, OpenSettings, Some("AtelierShell")),
                KeyBinding::new(close_tab_key, CloseActiveTab, Some("AtelierShell")),
                KeyBinding::new("ctrl-tab", NextTab, Some("AtelierShell")),
                KeyBinding::new("ctrl-shift-tab", PrevTab, Some("AtelierShell")),
                KeyBinding::new(save_key, SaveDocument, Some("KnowledgeWorkspace")),
                KeyBinding::new(find_key, KnowledgeFindInDoc, Some("KnowledgeWorkspace")),
                KeyBinding::new(bold_key, KnowledgeToggleBold, Some("KnowledgeEditor > Input")),
                KeyBinding::new(bold_key, KnowledgeToggleBold, Some("KnowledgeEditor")),
                KeyBinding::new(ssh_send_key, SshComposeSend, Some("SshCompose > Input")),
                KeyBinding::new(ssh_send_key, SshComposeSend, Some("SshCompose")),
                KeyBinding::new(ssh_send_key, DbRunSql, Some("DbSqlEditor > Input")),
                KeyBinding::new(ssh_send_key, DbRunSql, Some("DbSqlEditor")),
                KeyBinding::new(ssh_send_key, DbRunSql, Some("DbSqlEditorCompletion > Input")),
                KeyBinding::new(ssh_send_key, DbRunSql, Some("DbSqlEditorCompletion")),
                KeyBinding::new(ssh_send_key, DevToolRun, Some("DevToolsWorkspace > Input")),
                KeyBinding::new(ssh_send_key, DevToolRun, Some("DevToolsWorkspace")),
                // Standard SQL completion navigation (ONLY active when floating completion popup is open!)
                KeyBinding::new("down", DbCompletionNext, Some("DbSqlEditorCompletion > Input")),
                KeyBinding::new("up", DbCompletionPrev, Some("DbSqlEditorCompletion > Input")),
                KeyBinding::new("tab", DbCompletionApply, Some("DbSqlEditorCompletion > Input")),
                KeyBinding::new("enter", DbCompletionApply, Some("DbSqlEditorCompletion > Input")),
                KeyBinding::new("escape", DbCompletionDismiss, Some("DbSqlEditorCompletion > Input")),
                KeyBinding::new("alt-down", DbCompletionNext, Some("DbSqlEditor > Input")),
                KeyBinding::new("alt-up", DbCompletionPrev, Some("DbSqlEditor > Input")),
                KeyBinding::new("alt-enter", DbCompletionApply, Some("DbSqlEditor > Input")),
                KeyBinding::new("alt-up", SshHistoryPrev, Some("SshCompose > Input")),
                KeyBinding::new("alt-down", SshHistoryNext, Some("SshCompose > Input")),
                KeyBinding::new(find_key, SshSearch, Some("SshWorkspace")),
                KeyBinding::new("up", PaletteMoveUp, Some("CommandPalette > Input")),
                KeyBinding::new("down", PaletteMoveDown, Some("CommandPalette > Input")),
                KeyBinding::new("up", PaletteMoveUp, Some("CommandPalette")),
                KeyBinding::new("down", PaletteMoveDown, Some("CommandPalette")),
                KeyBinding::new("tab", SshCanvasTab, Some("SshTerminalCanvas")),
                KeyBinding::new("shift-tab", SshCanvasShiftTab, Some("SshTerminalCanvas")),
                KeyBinding::new("tab", RdpCanvasTab, Some("RdpCanvas")),
                KeyBinding::new("shift-tab", RdpCanvasShiftTab, Some("RdpCanvas")),
                KeyBinding::new("escape", CloseOverlay, Some("AtelierShell")),
            ]);

            let win_w = config.window_layout.width.clamp(960.0, 2560.0);
            let win_h = config.window_layout.height.clamp(640.0, 1600.0);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(win_w), px(win_h)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Atelier".into()),
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(16.0), px(16.0))),
                }),
                ..Default::default()
            };

            let e = engine_run.clone();
            let w = wake_notify.clone();
            let p = paths.clone();
            let cfg = config.clone();
            cx.open_window(options, move |window, cx| {
                theme::apply_atelier_theme(dark_mode, Some(window), cx);
                let view = cx.new(|cx| AtelierApp::new(e, w, p, cfg, window, cx));
                cx.new(|cx| Root::new(view, window, cx))
            })
            .expect("Failed to open Atelier main window");
        });

    engine.shutdown();
}
