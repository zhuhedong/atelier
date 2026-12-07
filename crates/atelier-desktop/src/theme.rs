//! Atelier Design System v3 — Color Tokens, Typography, and Theme Synchronization.
//!
//! Single source of truth mirroring `docs/design/src/tokens.css` and `docs/design/src/app.css`.
//! Quiet graphite/paper shell surfaces with warm brass (`#d8a24a`) reserved strictly for
//! pencil-draft borders, cursors, focus rings, and active switches.

use gpui::*;
use gpui_component::{ActiveTheme as _, Theme, ThemeMode};

/// Complete Atelier v3 palette for either Dark or Light mode.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct AtelierPalette {
    pub is_dark: bool,

    // Shell surface ramp
    /// Sidebar & code-well recessed surface (`#111110` / `#efece6`)
    pub bg_0: Hsla,
    /// Main window canvas (`#161615` / `#f7f5f0`)
    pub bg_1: Hsla,
    /// Cards, inputs, popovers, drawers (`#1c1c1a` / `#fdfcfa`)
    pub bg_2: Hsla,
    /// Elevated surface — active segmented button (`#262624` / `#ffffff`)
    pub bg_3: Hsla,
    /// Terminal & RDP viewport canvas (`#0c0c0b` / `#fbfaf7`)
    pub term_bg: Hsla,

    // Text hierarchy
    /// Primary text (`#ecebe7` / `#1d1b17`)
    pub text_1: Hsla,
    /// Secondary text (`#a8a7a1` / `#57534a`)
    pub text_2: Hsla,
    /// Auxiliary text & default icons (`#8c8b85` / `#716c62`)
    pub text_3: Hsla,

    // Translucent ink hairlines & interactive washes
    /// Standard divider (`ink @ 8%` dark / `9%` light)
    pub line: Hsla,
    /// Stronger border for keycaps & modals (`ink @ 14%` dark / `16%` light)
    pub line_2: Hsla,
    /// Subtle data-grid row divider (`ink @ 5%`)
    pub line_row: Hsla,
    /// Hover surface wash (`ink @ 5%` dark / `4.5%` light)
    pub raise: Hsla,
    /// Active / selected row surface (`ink @ 9%` dark / `8%` light)
    pub raise_2: Hsla,

    // Semantic indicators (restrained)
    /// Production & destructive risk (`#e5604f` / `#c43d2c`)
    pub danger: Hsla,
    /// Foreground text on solid danger background (`#fdfcfa`)
    pub danger_fg: Hsla,
    /// Subtle danger tint for broadcast & warning strips (`danger @ 10%`)
    pub danger_tint: Hsla,
    /// Connected / online dot (`#5cc08b` / `#1e8a52`)
    pub live: Hsla,

    // Primary button (ink-based, never blue)
    pub btn_bg: Hsla,
    pub btn_fg: Hsla,

    // Brass signature accent (drafts, caret, focus ring, switches only)
    pub accent: Hsla,
    /// Brass readable as text (darkened in light mode)
    pub accent_ink: Hsla,
    /// Dashed draft border (`accent @ 70%`)
    pub accent_border: Hsla,
    /// Text selection wash (`accent @ 35%`)
    pub accent_selection: Hsla,
    /// Text/knob drawn on top of brass fill
    pub on_accent: Hsla,

    // Modal backdrop
    pub scrim: Hsla,

    // Content colors — Terminal ANSI
    pub ansi_red: Hsla,
    pub ansi_yellow: Hsla,
    pub ansi_green: Hsla,
    pub ansi_cyan: Hsla,
    pub ansi_blue: Hsla,
    pub ansi_magenta: Hsla,

    // Content colors — SQL & Code Syntax
    pub syn_kw: Hsla,
    pub syn_str: Hsla,
    pub syn_num: Hsla,
    pub syn_fn: Hsla,

    // Content colors — 5-Color Knowledge Highlights (wash + ink)
    pub hl_yellow: Hsla,
    pub hl_green: Hsla,
    pub hl_blue: Hsla,
    pub hl_pink: Hsla,
    pub hl_purple: Hsla,
    pub hl_yellow_ink: Hsla,
    pub hl_green_ink: Hsla,
    pub hl_blue_ink: Hsla,
    pub hl_pink_ink: Hsla,
    pub hl_purple_ink: Hsla,
}

fn hex(v: u32) -> Hsla {
    rgb(v).into()
}

fn hex_alpha(v: u32, a: f32) -> Hsla {
    let mut c: Hsla = rgb(v).into();
    c.a = a;
    c
}

impl AtelierPalette {
    pub fn dark() -> Self {
        let ink = 0xECEBE7;
        let accent = 0xD8A24A;
        let danger = 0xE5604F;
        Self {
            is_dark: true,
            bg_0: hex(0x111110),
            bg_1: hex(0x161615),
            bg_2: hex(0x1C1C1A),
            bg_3: hex(0x262624),
            term_bg: hex(0x0C0C0B),

            text_1: hex(0xECEBE7),
            text_2: hex(0xA8A7A1),
            text_3: hex(0x8C8B85),

            line: hex_alpha(ink, 0.08),
            line_2: hex_alpha(ink, 0.14),
            line_row: hex_alpha(ink, 0.05),
            raise: hex_alpha(ink, 0.05),
            raise_2: hex_alpha(ink, 0.09),

            danger: hex(danger),
            danger_fg: hex(0xFDFCFA),
            danger_tint: hex_alpha(danger, 0.10),
            live: hex(0x5CC08B),

            btn_bg: hex(0xECEBE7),
            btn_fg: hex(0x161615),

            accent: hex(accent),
            accent_ink: hex(accent),
            accent_border: hex_alpha(accent, 0.70),
            accent_selection: hex_alpha(accent, 0.35),
            on_accent: hex(0x161615),

            scrim: hex_alpha(0x000000, 0.45),

            ansi_red: hex(0xE07A6B),
            ansi_yellow: hex(0xD6B36A),
            ansi_green: hex(0x8FC08A),
            ansi_cyan: hex(0x72B8C0),
            ansi_blue: hex(0x7FA6D9),
            ansi_magenta: hex(0xC191D1),

            syn_kw: hex(0xD9B97F),
            syn_str: hex(0x9CC494),
            syn_num: hex(0xDD9C7C),
            syn_fn: hex(0x8FB5DC),

            hl_yellow: hex_alpha(0xE9C46A, 0.30),
            hl_green: hex_alpha(0x8FCF9B, 0.26),
            hl_blue: hex_alpha(0x7FB3E6, 0.28),
            hl_pink: hex_alpha(0xE79AB0, 0.28),
            hl_purple: hex_alpha(0xB79BE6, 0.28),
            hl_yellow_ink: hex(0xE9C46A),
            hl_green_ink: hex(0x8FCF9B),
            hl_blue_ink: hex(0x7FB3E6),
            hl_pink_ink: hex(0xE79AB0),
            hl_purple_ink: hex(0xB79BE6),
        }
    }

    pub fn light() -> Self {
        let ink = 0x1D1B17;
        let accent = 0xD8A24A;
        let danger = 0xC43D2C;
        Self {
            is_dark: false,
            bg_0: hex(0xEFECE6),
            bg_1: hex(0xF7F5F0),
            bg_2: hex(0xFDFCFA),
            bg_3: hex(0xFFFFFF),
            term_bg: hex(0xFBFAF7),

            text_1: hex(0x1D1B17),
            text_2: hex(0x57534A),
            text_3: hex(0x716C62),

            line: hex_alpha(ink, 0.09),
            line_2: hex_alpha(ink, 0.16),
            line_row: hex_alpha(ink, 0.05),
            raise: hex_alpha(ink, 0.045),
            raise_2: hex_alpha(ink, 0.08),

            danger: hex(danger),
            danger_fg: hex(0xFDFCFA),
            danger_tint: hex_alpha(danger, 0.10),
            live: hex(0x1E8A52),

            btn_bg: hex(0x1D1B17),
            btn_fg: hex(0xFDFCFA),

            accent: hex(accent),
            // Oklab 52% #d8a24a + 48% #1d1b17 -> warm readable brass ink on light paper
            accent_ink: hex(0x785B2D),
            accent_border: hex_alpha(accent, 0.70),
            accent_selection: hex_alpha(accent, 0.35),
            on_accent: hex(0x1D1B17),

            scrim: hex_alpha(ink, 0.22),

            ansi_red: hex(0xB8402F),
            ansi_yellow: hex(0x8A6510),
            ansi_green: hex(0x2F7D3B),
            ansi_cyan: hex(0x1F7480),
            ansi_blue: hex(0x2F5FA8),
            ansi_magenta: hex(0x8A4AA0),

            syn_kw: hex(0x8A5F14),
            syn_str: hex(0x2F7D3B),
            syn_num: hex(0xA5502A),
            syn_fn: hex(0x2F5FA8),

            hl_yellow: hex_alpha(0xF0C850, 0.50),
            hl_green: hex_alpha(0x96D2A0, 0.50),
            hl_blue: hex_alpha(0x8CB9EB, 0.50),
            hl_pink: hex_alpha(0xF0A0B9, 0.45),
            hl_purple: hex_alpha(0xBEA5EB, 0.45),
            hl_yellow_ink: hex(0xC9A227),
            hl_green_ink: hex(0x4FA866),
            hl_blue_ink: hex(0x4A8FD6),
            hl_pink_ink: hex(0xD66A8C),
            hl_purple_ink: hex(0x8D6AD6),
        }
    }

    pub fn for_mode(dark: bool) -> Self {
        if dark {
            Self::dark()
        } else {
            Self::light()
        }
    }
}

/// Returns the active Atelier v3 palette matching the current GPUI theme mode.
pub fn palette(cx: &App) -> AtelierPalette {
    AtelierPalette::for_mode(cx.theme().is_dark())
}

/// Platform-appropriate UI font family (PingFang SC / Microsoft YaHei / system UI).
pub fn ui_font_family() -> &'static str {
    if cfg!(target_os = "macos") {
        ".SystemUIFont"
    } else if cfg!(target_os = "windows") {
        "Microsoft YaHei UI"
    } else {
        "sans-serif"
    }
}

/// Platform-appropriate monospace font family.
pub fn mono_font_family() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(target_os = "windows") {
        "Consolas"
    } else {
        "DejaVu Sans Mono"
    }
}

/// Applies the full Atelier v3 palette and typography onto `gpui-component`'s global `Theme`.
///
/// Must be called at startup and whenever the user toggles Dark / Light mode so that
/// built-in `Input`, `Button`, scrollbars, and custom Atelier components stay 100% unified.
pub fn apply_atelier_theme(dark: bool, window: Option<&mut Window>, cx: &mut App) {
    let mode = if dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    Theme::change(mode, None, cx);

    let p = AtelierPalette::for_mode(dark);
    let theme = Theme::global_mut(cx);
    theme.mode = mode;
    theme.font_family = ui_font_family().into();
    theme.font_size = px(13.0);
    theme.mono_font_family = mono_font_family().into();
    theme.mono_font_size = px(13.0);
    theme.radius = px(6.0);
    theme.radius_lg = px(12.0);
    theme.shadow = false;

    let c = &mut theme.colors;
    c.background = p.bg_1;
    c.foreground = p.text_1;
    c.border = p.line;
    c.input = p.line_2;
    c.ring = p.accent;
    c.caret = p.accent;
    c.selection = p.accent_selection;

    // Ink primary buttons (never blue!)
    c.primary = p.btn_bg;
    c.primary_foreground = p.btn_fg;
    c.primary_hover = p.btn_bg.opacity(0.90);
    c.primary_active = p.btn_bg.opacity(0.82);

    // Subtle neutral secondary buttons & cards
    c.secondary = p.bg_2;
    c.secondary_foreground = p.text_1;
    c.secondary_hover = p.raise_2;
    c.secondary_active = p.raise_2;

    c.accent = p.raise;
    c.accent_foreground = p.text_1;
    c.muted = p.bg_2;
    c.muted_foreground = p.text_3;

    c.popover = p.bg_2;
    c.popover_foreground = p.text_1;
    c.group_box = p.bg_2;
    c.group_box_foreground = p.text_1;

    c.sidebar = p.bg_0;
    c.sidebar_foreground = p.text_2;
    c.sidebar_border = p.line;
    c.sidebar_accent = p.raise_2;
    c.sidebar_accent_foreground = p.text_1;
    c.sidebar_primary = p.raise_2;
    c.sidebar_primary_foreground = p.text_1;

    c.list = p.bg_1;
    c.list_even = p.bg_1;
    c.list_head = p.bg_1;
    c.list_hover = p.raise;
    c.list_active = p.raise_2;
    c.list_active_border = p.line;

    c.table = p.bg_1;
    c.table_even = p.bg_1;
    c.table_head = p.bg_1;
    c.table_head_foreground = p.text_3;
    c.table_hover = p.raise;
    c.table_active = p.raise_2;
    c.table_active_border = p.line;
    c.table_row_border = p.line_row;

    c.tab = p.bg_1;
    c.tab_bar = p.bg_1;
    c.tab_bar_segmented = p.raise;
    c.tab_foreground = p.text_3;
    c.tab_active = p.raise_2;
    c.tab_active_foreground = p.text_1;

    c.title_bar = p.bg_1;
    c.title_bar_border = p.line;

    c.danger = p.danger;
    c.danger_foreground = hex(0xFDFCFA);
    c.danger_hover = p.danger.opacity(0.90);
    c.danger_active = p.danger.opacity(0.80);

    c.success = p.live;
    c.success_foreground = p.on_accent;
    c.warning = p.accent;
    c.warning_foreground = p.on_accent;
    c.info = p.text_2;
    c.info_foreground = p.bg_1;

    c.switch = p.accent;
    c.switch_thumb = p.on_accent;
    c.link = p.text_1;
    c.link_hover = p.accent_ink;
    c.link_active = p.accent_ink;
    c.overlay = p.scrim;

    c.scrollbar = Hsla::transparent_black();
    c.scrollbar_thumb = p.line_2;
    c.scrollbar_thumb_hover = p.text_3;

    if let Some(window) = window {
        window.refresh();
    }
    cx.refresh_windows();
}

/// Formats an integer with ASCII thousands separators (`1284` -> `"1,284"`).
pub fn format_thousands(n: usize) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Design spacing & dimension constants (multiples of 4px, matching `docs/design/src/app.css`).
pub mod dim {
    use gpui::{Pixels, px};

    pub const BAR_H: Pixels = px(44.0);
    pub const TOOL_H: Pixels = px(44.0);
    pub const SIDEBAR_W: Pixels = px(248.0);
    pub const STATUS_H: Pixels = px(28.0);
    pub const ROW_H: Pixels = px(32.0);
    pub const BTN_H: Pixels = px(28.0);
    pub const BTN_LG_H: Pixels = px(32.0);
    pub const READER_COL_W: Pixels = px(680.0);
    pub const NOTE_COL_W: Pixels = px(240.0);
    pub const PALETTE_W: Pixels = px(640.0);
    pub const INSPECTOR_W: Pixels = px(312.0);
    pub const DRAWER_W: Pixels = px(320.0);

    pub const RAD_KBD: Pixels = px(4.0);
    pub const RAD_BTN: Pixels = px(6.0);
    pub const RAD_ROW: Pixels = px(8.0);
    pub const RAD_CARD: Pixels = px(12.0);
    pub const RAD_SCENE: Pixels = px(16.0);
}
