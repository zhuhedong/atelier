pub mod devtools;
pub mod knowledge;
pub mod launcher;
pub mod rdp;
pub mod settings;
pub mod ssh;
pub mod store;

use atelier_protocol::EnvironmentLevel;
use gpui::*;

pub fn pill(label: impl Into<SharedString>, bg: Rgba) -> impl IntoElement {
    div()
        .px_2()
        .py(px(2.0))
        .rounded_sm()
        .bg(bg)
        .text_xs()
        .text_color(rgb(0xF8FAFC))
        .child(label.into())
}

pub fn env_color(env: EnvironmentLevel) -> Rgba {
    match env {
        EnvironmentLevel::Prod => rgb(0xDC2626),
        EnvironmentLevel::Staging => rgb(0xD97706),
        EnvironmentLevel::Dev => rgb(0x2563EB),
    }
}
