//! Atelier Design System v3 — Kubai Linear SVG Icons & Combined GPUI AssetSource.
//!
//! All icons come from Kubai Icons (MIT, `assets/icons/LICENSE`), 24px grid, stroke-width 2,
//! except `atelier.svg`, the project's own mark drawn to the same grid (`docs/design/src/brand.mjs`).
//! GPUI renders SVGs as alpha masks tinted via `.text_color(...)`, so icons automatically
//! inherit the surrounding text color per the v3 design rule.

use gpui::{
    AssetSource, Hsla, InteractiveElement as _, Pixels, Result, SharedString, Styled as _, Svg, px,
    svg,
};
use std::borrow::Cow;

macro_rules! define_icons {
    ($($variant:ident => $file:literal),* $(,)?) => {
        #[allow(dead_code)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Icon {
            $($variant,)*
        }

        #[allow(dead_code)]
        impl Icon {
            pub const ALL: &'static [Icon] = &[$(Icon::$variant,)*];

            pub fn asset_path(self) -> &'static str {
                match self {
                    $(Icon::$variant => concat!("atelier/", $file, ".svg"),)*
                }
            }

            pub fn bytes(self) -> &'static [u8] {
                match self {
                    $(Icon::$variant => include_bytes!(concat!("../assets/icons/", $file, ".svg")),)*
                }
            }
        }

        fn lookup_atelier_icon(path: &str) -> Option<&'static [u8]> {
            match path {
                $(concat!("atelier/", $file, ".svg") => Some(include_bytes!(concat!("../assets/icons/", $file, ".svg"))),)*
                _ => None,
            }
        }

        fn list_atelier_icons(prefix: &str) -> Vec<SharedString> {
            let mut out = Vec::new();
            $(
                let p = concat!("atelier/", $file, ".svg");
                if p.starts_with(prefix) {
                    out.push(SharedString::from(p));
                }
            )*
            out
        }
    };
}

define_icons! {
    Activity => "activity",
    ArrowDown => "arrow-down",
    ArrowLeftRight => "arrow-left-right",
    ArrowRight => "arrow-right",
    ArrowUp => "arrow-up",
    ArrowUpRight => "arrow-up-right",
    Atelier => "atelier",
    BookOpen => "book-open",
    Bookmark => "bookmark",
    Braces => "braces",
    Check => "check",
    ChevronDown => "chevron-down",
    ChevronLeft => "chevron-left",
    ChevronRight => "chevron-right",
    ChevronUp => "chevron-up",
    ChevronsUpDown => "chevrons-up-down",
    CircleAlert => "circle-alert",
    CircleStop => "circle-stop",
    Clipboard => "clipboard",
    Clock => "clock",
    Cloud => "cloud",
    Code => "code",
    Columns2 => "columns-2",
    Copy => "copy",
    CornerDownLeft => "corner-down-left",
    Cpu => "cpu",
    Database => "database",
    Download => "download",
    ExternalLink => "external-link",
    Eye => "eye",
    EyeOff => "eye-off",
    FileCode => "file-code",
    FileText => "file-text",
    Filter => "filter",
    Fingerprint => "fingerprint",
    Folder => "folder",
    FolderOpen => "folder-open",
    GitBranch => "git-branch",
    Globe => "globe",
    Grid => "grid",
    HardDrive => "hard-drive",
    Hash => "hash",
    Highlighter => "highlighter",
    History => "history",
    Home => "home",
    Info => "info",
    Key => "key",
    KeyRound => "key-round",
    Keyboard => "keyboard",
    Laptop => "laptop",
    Layers => "layers",
    Library => "library",
    Link => "link",
    List => "list",
    Lock => "lock",
    LockOpen => "lock-open",
    Maximize => "maximize",
    MessageSquare => "message-square",
    Minimize => "minimize",
    Monitor => "monitor",
    Moon => "moon",
    MoreHorizontal => "more-horizontal",
    Network => "network",
    Package => "package",
    PanelRight => "panel-right",
    Pencil => "pencil",
    PencilLine => "pencil-line",
    Play => "play",
    Plug => "plug",
    Plus => "plus",
    Power => "power",
    Puzzle => "puzzle",
    RadioTower => "radio-tower",
    Rss => "rss",
    Scissors => "scissors",
    Search => "search",
    Send => "send",
    Server => "server",
    Settings => "settings",
    Shield => "shield",
    ShieldCheck => "shield-check",
    Sidebar => "sidebar",
    Split => "split",
    SquareTerminal => "square-terminal",
    Sun => "sun",
    Sync => "sync",
    Table => "table",
    Tag => "tag",
    Terminal => "terminal",
    Trash => "trash",
    TriangleAlert => "triangle-alert",
    Unplug => "unplug",
    Upload => "upload",
    Wrench => "wrench",
    X => "x",
    Zap => "zap",
}

/// Combined GPUI `AssetSource`: serves embedded Kubai linear icons under `"atelier/*.svg"`
/// and delegates all other asset lookups to `gpui_component_assets::Assets`.
pub struct AtelierAssets;

impl AssetSource for AtelierAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path.is_empty() {
            return Ok(None);
        }
        if let Some(bytes) = lookup_atelier_icon(path) {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        gpui_component_assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = list_atelier_icons(path);
        if let Ok(mut base) = gpui_component_assets::Assets.list(path) {
            items.append(&mut base);
        }
        Ok(items)
    }
}

/// Renders an Atelier Kubai linear icon at the requested pixel size and explicit tint color.
///
/// NOTE: GPUI 0.2.2's `Svg::paint` only invokes `window.paint_svg` when `style.text.color`
/// is `Some(...)` directly on the `Svg` element (it does NOT inherit parent `Div` text color).
/// Every icon helper here therefore sets `.text_color(...)` unconditionally so icons can never
/// silently render blank.
pub fn render_icon(icon: Icon, size_px: Pixels, color: Hsla) -> Svg {
    svg()
        .path(icon.asset_path())
        .size(size_px)
        .flex_none()
        .text_color(color)
}

/// Standard 16px interface icon with explicit base color and group-hover color shift.
pub fn icon_16_hover(
    icon: Icon,
    color: Hsla,
    group: impl Into<SharedString>,
    hover_color: Hsla,
) -> Svg {
    render_icon(icon, px(16.0), color).group_hover(group, move |s| s.text_color(hover_color))
}

/// Compact 14px interface icon with explicit base color and group-hover color shift.
pub fn icon_14_hover(
    icon: Icon,
    color: Hsla,
    group: impl Into<SharedString>,
    hover_color: Hsla,
) -> Svg {
    render_icon(icon, px(14.0), color).group_hover(group, move |s| s.text_color(hover_color))
}

/// Standard 16px interface icon (Kubai v3 default display size).
pub fn icon_16(icon: Icon, color: Hsla) -> Svg {
    render_icon(icon, px(16.0), color)
}

/// Compact 14px icon for status bars, pencil badges, inline hints, and close buttons.
pub fn icon_14(icon: Icon, color: Hsla) -> Svg {
    render_icon(icon, px(14.0), color)
}

/// Small 12px chevron/breadcrumb icon.
pub fn icon_12(icon: Icon, color: Hsla) -> Svg {
    render_icon(icon, px(12.0), color)
}

/// Medium 18px icon for command palette and launcher search inputs.
pub fn icon_18(icon: Icon, color: Hsla) -> Svg {
    render_icon(icon, px(18.0), color)
}

/// Large 24px icon for device tiles in Sync settings.
pub fn icon_24(icon: Icon, color: Hsla) -> Svg {
    render_icon(icon, px(24.0), color)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn all_embedded_kubai_icons_load_and_rasterize_visible_alpha() {
        let src = AtelierAssets;
        let opts = resvg::usvg::Options::default();
        for &ic in Icon::ALL {
            let loaded = src
                .load(ic.asset_path())
                .expect("asset load should not error")
                .expect("embedded icon bytes must exist");
            let text = std::str::from_utf8(&loaded).expect("svg must be utf8");
            assert!(
                text.contains("<svg") && text.contains("viewBox=\"0 0 24 24\""),
                "icon {:?} missing expected 24x24 svg header",
                ic
            );
            let tree = resvg::usvg::Tree::from_data(&loaded, &opts)
                .unwrap_or_else(|e| panic!("icon {:?} failed usvg parse: {e}", ic));
            let mut pixmap = resvg::tiny_skia::Pixmap::new(32, 32).expect("pixmap");
            let scale = 32.0 / tree.size().width();
            resvg::render(
                &tree,
                resvg::tiny_skia::Transform::from_scale(scale, scale),
                &mut pixmap.as_mut(),
            );
            let visible_px = pixmap.pixels().iter().filter(|p| p.alpha() > 0).count();
            assert!(
                visible_px > 0,
                "icon {:?} rasterized to 0 visible pixels",
                ic
            );
        }
    }
}
