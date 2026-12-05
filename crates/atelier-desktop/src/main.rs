//! `atelier-desktop` — Production GPUI (0.2.2 + gpui-component 0.5.1) Microkernel Host Shell.
//!
//! Honors ADR-001 (GPUI accepted), RFC-01 (microkernel protocol + minimal permissions),
//! and RFC-06 (Vault lock/unlock lifecycle, Workspace Presets, Unified Project Hub,
//! Network Proxy split-routing, Multi-Process Diagnostics, Task Center, Dev Micro-Tools,
//! and Terminal-safe cross-platform keybindings).

mod app;
mod views;

use app::{AtelierApp, CloseOverlay, ToggleCommandPalette};
use atelier_host_core::{AppPaths, HostConfig, HostEngine};
use gpui::*;
use gpui_component::{Root, Theme, ThemeMode};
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
        .with_assets(gpui_component_assets::Assets)
        .run(move |cx| {
            gpui_component::init(cx);
            Theme::change(
                if dark_mode {
                    ThemeMode::Dark
                } else {
                    ThemeMode::Light
                },
                None,
                cx,
            );

            // RFC-06 Terminal Passthrough compliant shortcuts:
            // macOS uses `cmd-k`, Windows/Linux uses `ctrl-shift-k` so terminal `Ctrl+K` is never hijacked.
            #[cfg(target_os = "macos")]
            let palette_key = "cmd-k";
            #[cfg(not(target_os = "macos"))]
            let palette_key = "ctrl-shift-k";

            cx.bind_keys([
                KeyBinding::new(palette_key, ToggleCommandPalette, None),
                KeyBinding::new("escape", CloseOverlay, None),
            ]);

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1340.0), px(840.0)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Atelier — 个人微内核工作台".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };

            let e = engine_run.clone();
            let w = wake_notify.clone();
            let p = paths.clone();
            let cfg = config.clone();
            cx.open_window(options, move |window, cx| {
                let view = cx.new(|cx| AtelierApp::new(e, w, p, cfg, window, cx));
                cx.new(|cx| Root::new(view, window, cx))
            })
            .expect("Failed to open Atelier main window");
        });

    engine.shutdown();
}
