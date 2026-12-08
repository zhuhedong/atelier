//! Atelier Design System v3 — Reusable UI Primitives.
//!
//! Quiet, borderless rows, ink primary buttons, 2px production ticks, 6px status dots,
//! keycaps, brass toggle switches, segmented controls, and pencil-draft badges.
//! Directly implements the component vocabulary from `docs/design/src/app.css`.

use crate::icons::{Icon, icon_12, icon_14, icon_16, icon_16_hover};
use crate::theme::{AtelierPalette, dim, mono_font_family};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{Input, InputState};
use gpui_component::{h_flex, v_flex};

/// Button visual variants per v3 (`system.html` §06).
/// Note: Primary uses the ink color (`btn_bg`/`btn_fg`), NEVER saturated blue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    /// Default quiet button (transparent until hover)
    Ghost,
    /// Secondary bordered button (`raise` bg + 1px `line` border)
    Secondary,
    /// Primary ink button (`#ecebe7` on dark / `#1d1b17` on light)
    Primary,
    /// Active toggle state (`raise_2` bg + `text_1`)
    Active,
    /// Destructive confirm action (`danger` tint + `danger` border/text)
    Danger,
}

/// Builds an interactive Atelier v3 button (`h=28px` default, `h=32px` when `large=true`).
pub fn v3_btn(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    leading_icon: Option<Icon>,
    kind: BtnKind,
    large: bool,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let (bg, hover_bg, fg, ic_color, border_color) = match kind {
        BtnKind::Ghost => (
            Hsla::transparent_black(),
            pal.raise,
            pal.text_2,
            pal.text_3,
            None,
        ),
        BtnKind::Secondary => (pal.raise, pal.raise_2, pal.text_1, pal.text_3, Some(pal.line)),
        BtnKind::Primary => (
            pal.btn_bg,
            pal.btn_bg.opacity(0.90),
            pal.btn_fg,
            pal.btn_fg,
            None,
        ),
        BtnKind::Active => (pal.raise_2, pal.raise_2, pal.text_1, pal.text_2, None),
        BtnKind::Danger => (
            pal.danger_tint,
            pal.danger.opacity(0.18),
            pal.danger,
            pal.danger,
            Some(pal.danger.opacity(0.35)),
        ),
    };

    let h = if large { dim::BTN_LG_H } else { dim::BTN_H };
    let pad_x = if large { px(12.0) } else { px(10.0) };
    let rad = if large { dim::RAD_ROW } else { dim::RAD_BTN };

    let mut el = h_flex()
        .id(id)
        .flex_none()
        .h(h)
        .px(pad_x)
        .gap(px(6.0))
        .items_center()
        .justify_center()
        .rounded(rad)
        .bg(bg)
        .text_size(px(13.0))
        .line_height(px(20.0))
        .text_color(fg)
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg));

    if kind == BtnKind::Primary {
        el = el.font_weight(FontWeight::MEDIUM);
    }
    if let Some(bc) = border_color {
        el = el.border_1().border_color(bc);
    }
    if let Some(ic) = leading_icon {
        el = el.child(icon_16(ic, ic_color));
    }
    el.child(div().whitespace_nowrap().child(label.into()))
}

/// 28×28 icon-only square button (`.ibtn`).
pub fn icon_btn(
    id: impl Into<ElementId>,
    icon: Icon,
    active: bool,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let elem_id: ElementId = id.into();
    let grp: SharedString = format!("ibtn-grp-{elem_id:?}").into();
    let bg = if active {
        pal.raise_2
    } else {
        Hsla::transparent_black()
    };
    let ic_col = if active { pal.text_1 } else { pal.text_3 };
    let hover_bg = if active { pal.raise_2 } else { pal.raise };
    let hover_col = if active { pal.text_1 } else { pal.text_2 };

    div()
        .id(elem_id)
        .group(grp.clone())
        .flex()
        .flex_none()
        .size(px(28.0))
        .items_center()
        .justify_center()
        .rounded(dim::RAD_BTN)
        .bg(bg)
        .text_color(ic_col)
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg).text_color(hover_col))
        .child(icon_16_hover(icon, ic_col, grp, hover_col))
}

/// Small chip button (`.chip`, h=24px, radius 6px, hairline border) for quick SSH commands.
pub fn chip_btn(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let hover_bg = pal.raise;
    h_flex()
        .id(id)
        .flex_none()
        .h(px(24.0))
        .px(px(8.0))
        .items_center()
        .rounded(dim::RAD_BTN)
        .border_1()
        .border_color(pal.line)
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(pal.text_2)
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .child(div().whitespace_nowrap().child(label.into()))
}

/// Keycap (`.kbd`, min-w 18px, h 18px, radius 4px, mono 11px).
pub fn kbd(label: impl Into<SharedString>, pal: &AtelierPalette) -> Div {
    div()
        .flex()
        .flex_none()
        .whitespace_nowrap()
        .min_w(px(18.0))
        .h(px(18.0))
        .px(px(4.0))
        .items_center()
        .justify_center()
        .rounded(dim::RAD_KBD)
        .border_1()
        .border_color(pal.line_2)
        .font_family(mono_font_family())
        .text_size(px(11.0))
        .line_height(px(12.0))
        .text_color(pal.text_3)
        .child(label.into())
}

/// Keycap rendered inside a Primary ink button (uses inverted foreground tint).
pub fn kbd_on_pri(label: impl Into<SharedString>, pal: &AtelierPalette) -> Div {
    div()
        .flex()
        .flex_none()
        .whitespace_nowrap()
        .min_w(px(18.0))
        .h(px(18.0))
        .px(px(4.0))
        .items_center()
        .justify_center()
        .rounded(dim::RAD_KBD)
        .border_1()
        .border_color(pal.btn_fg.opacity(0.35))
        .font_family(mono_font_family())
        .text_size(px(11.0))
        .line_height(px(12.0))
        .text_color(pal.btn_fg)
        .child(label.into())
}

/// 2×12px red vertical tick for Production tabs and connections (`.tick`).
pub fn prod_tick(pal: &AtelierPalette) -> Div {
    div()
        .flex_none()
        .w(px(2.0))
        .h(px(12.0))
        .rounded(px(1.0))
        .bg(pal.danger)
}

/// Environment tag (`.env`): ONLY Production is colored (`danger`), Staging is neutral, Dev is omitted.
pub fn env_badge(env: &str, pal: &AtelierPalette) -> Option<Div> {
    let lower = env.trim().to_ascii_lowercase();
    if lower == "prod" || lower == "production" {
        Some(
            h_flex()
                .flex_none()
                .gap(px(6.0))
                .items_center()
                .child(prod_tick(pal))
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.danger)
                        .whitespace_nowrap()
                        .child("生产"),
                ),
        )
    } else if lower == "staging" || lower == "stage" || lower == "uat" {
        Some(
            h_flex()
                .flex_none()
                .gap(px(6.0))
                .items_center()
                .child(
                    div()
                        .flex_none()
                        .w(px(2.0))
                        .h(px(12.0))
                        .rounded(px(1.0))
                        .bg(pal.text_3),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_2)
                        .whitespace_nowrap()
                        .child("预发"),
                ),
        )
    } else {
        None
    }
}

/// 6px connection status dot (`.dot`): solid green when live, hollow 1.5px ring when offline.
pub fn status_dot(live: bool, pal: &AtelierPalette) -> Div {
    let base = div().flex_none().size(px(6.0)).rounded_full();
    if live {
        base.bg(pal.live)
    } else {
        base.border(px(1.5)).border_color(pal.text_3)
    }
}

/// Brass toggle switch (`.sw`, 32×20px).
pub fn toggle_switch(id: impl Into<ElementId>, on: bool, pal: &AtelierPalette) -> Stateful<Div> {
    let mut track = div()
        .id(id)
        .relative()
        .flex_none()
        .w(px(32.0))
        .h(px(20.0))
        .rounded_full()
        .cursor_pointer();
    if on {
        track = track.bg(pal.accent);
    } else {
        track = track.bg(pal.raise_2).border_1().border_color(pal.line);
    }
    let knob = div()
        .absolute()
        .top(if on { px(3.0) } else { px(2.0) })
        .left(if on { px(15.0) } else { px(2.0) })
        .size(px(14.0))
        .rounded_full()
        .bg(if on { pal.on_accent } else { pal.text_3 });
    track.child(knob)
}

/// Brass pencil-draft indicator (`.pencil`, `pencil-line` 14px + brass text).
pub fn pencil_label(text: impl Into<SharedString>, pal: &AtelierPalette) -> Div {
    h_flex()
        .flex_none()
        .gap(px(6.0))
        .items_center()
        .child(icon_14(Icon::PencilLine, pal.accent_ink))
        .child(
            div()
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.accent_ink)
                .whitespace_nowrap()
                .child(text.into()),
        )
}

/// Segmented control wrapper (`.seg`).
pub fn seg_container(pal: &AtelierPalette) -> Div {
    h_flex()
        .flex_none()
        .gap(px(2.0))
        .p(px(2.0))
        .rounded(dim::RAD_ROW)
        .bg(pal.raise)
}

/// Individual segment button inside `seg_container`.
pub fn seg_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let hover_bg = if active { pal.bg_3 } else { pal.raise };
    h_flex()
        .id(id)
        .flex_none()
        .h(px(24.0))
        .px(px(10.0))
        .items_center()
        .justify_center()
        .rounded(dim::RAD_BTN)
        .border_1()
        .text_size(px(13.0))
        .line_height(px(20.0))
        .cursor_pointer()
        .when(active, |el| {
            el.bg(pal.bg_3)
                .text_color(pal.text_1)
                .border_color(pal.line)
        })
        .when(!active, |el| {
            el.border_color(Hsla::transparent_black())
                .text_color(pal.text_3)
                .hover(move |s| s.bg(hover_bg))
        })
        .child(div().whitespace_nowrap().child(label.into()))
}

/// Sidebar group label (`.grp`, h=24px, mt=16px unless `first`, 12px `text_3`).
pub fn sidebar_group(
    title: impl Into<SharedString>,
    env: Option<&str>,
    first: bool,
    pal: &AtelierPalette,
) -> Div {
    h_flex()
        .flex_none()
        .w_full()
        .h(px(24.0))
        .when(!first, |el| el.mt(px(16.0)))
        .px(px(8.0))
        .gap(px(8.0))
        .items_center()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(px(12.0))
                .line_height(px(16.0))
                .text_color(pal.text_3)
                .child(title.into()),
        )
        .when_some(env.and_then(|e| env_badge(e, pal)), |el, badge| {
            el.child(badge)
        })
}

/// Single-line quiet sidebar row (`.row`, min-h 32px, radius 8px, no border).
pub fn sidebar_row(
    id: impl Into<ElementId>,
    icon: Option<Icon>,
    label: impl Into<SharedString>,
    meta: Option<SharedString>,
    active: bool,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let bg = if active {
        pal.raise_2
    } else {
        Hsla::transparent_black()
    };
    let hover_bg = if active { pal.raise_2 } else { pal.raise };
    let fg = if active { pal.text_1 } else { pal.text_2 };
    let ic_col = if active { pal.text_2 } else { pal.text_3 };

    h_flex()
        .id(id)
        .flex_none()
        .w_full()
        .min_h(dim::ROW_H)
        .px(px(8.0))
        .gap(px(8.0))
        .items_center()
        .rounded(dim::RAD_ROW)
        .bg(bg)
        .text_size(px(13.0))
        .line_height(px(20.0))
        .text_color(fg)
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .when_some(icon, |el, ic| el.child(icon_16(ic, ic_col)))
        .child(div().flex_1().min_w_0().truncate().child(label.into()))
        .when_some(meta, |el, m| {
            el.child(
                div()
                    .flex_none()
                    .pl(px(8.0))
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(m),
            )
        })
}

/// Two-line quiet sidebar row (`.row.row2`, min-h 48px, optional icon or status dot).
#[allow(clippy::too_many_arguments)]
pub fn sidebar_row2(
    id: impl Into<ElementId>,
    leading: RowLeading,
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
    subtitle_mono: bool,
    meta: Option<SharedString>,
    active: bool,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let bg = if active {
        pal.raise_2
    } else {
        Hsla::transparent_black()
    };
    let hover_bg = if active { pal.raise_2 } else { pal.raise };
    let fg = if active { pal.text_1 } else { pal.text_2 };
    let ic_col = if active { pal.text_2 } else { pal.text_3 };

    let lead_el: AnyElement = match leading {
        RowLeading::Icon(ic) => div().mt(px(2.0)).child(icon_16(ic, ic_col)).into_any_element(),
        RowLeading::Dot(live) => div()
            .mt(px(7.0))
            .px(px(5.0))
            .child(status_dot(live, pal))
            .into_any_element(),
    };

    let mut sub_div = div()
        .w_full()
        .truncate()
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(pal.text_3);
    if subtitle_mono {
        sub_div = sub_div.font_family(mono_font_family());
    }

    h_flex()
        .id(id)
        .flex_none()
        .w_full()
        .min_h(px(48.0))
        .px(px(8.0))
        .py(px(6.0))
        .gap(px(8.0))
        .items_start()
        .rounded(dim::RAD_ROW)
        .bg(bg)
        .text_color(fg)
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .child(lead_el)
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .w_full()
                        .truncate()
                        .text_size(px(13.0))
                        .line_height(px(20.0))
                        .child(title.into()),
                )
                .child(sub_div.child(subtitle.into())),
        )
        .when_some(meta, |el, m| {
            el.child(
                div()
                    .flex_none()
                    .mt(px(2.0))
                    .pl(px(8.0))
                    .font_family(mono_font_family())
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(m),
            )
        })
}

#[derive(Debug, Clone, Copy)]
pub enum RowLeading {
    Icon(Icon),
    Dot(bool),
}

/// Standard 44px view toolbar (`.tool`) with bottom hairline.
pub fn toolbar(pal: &AtelierPalette) -> Div {
    h_flex()
        .flex_none()
        .w_full()
        .h(dim::TOOL_H)
        .pl(px(16.0))
        .pr(px(12.0))
        .gap(px(8.0))
        .items_center()
        .overflow_hidden()
        .border_b_1()
        .border_color(pal.line)
}

/// Standard 28px bottom status bar (`.status`) with top hairline.
pub fn status_bar(pal: &AtelierPalette) -> Div {
    h_flex()
        .flex_none()
        .w_full()
        .h(dim::STATUS_H)
        .pl(px(16.0))
        .pr(px(12.0))
        .gap(px(16.0))
        .items_center()
        .overflow_hidden()
        .border_t_1()
        .border_color(pal.line)
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(pal.text_3)
}

/// Settings card container (`.card`, rounded 12px, `bg_2`, 1px `line` border).
pub fn settings_card(pal: &AtelierPalette) -> Div {
    v_flex()
        .flex_none()
        .w_full()
        .rounded(dim::RAD_CARD)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line)
        .overflow_hidden()
}

/// Key-value row inside `settings_card` (`.kv`, min-h 52px, 160px label col).
pub fn kv_row(
    label: impl Into<SharedString>,
    first: bool,
    pal: &AtelierPalette,
) -> Div {
    h_flex()
        .flex_none()
        .w_full()
        .min_h(px(52.0))
        .px(px(16.0))
        .py(px(8.0))
        .gap(px(16.0))
        .items_center()
        .when(!first, |el| el.border_t_1().border_color(pal.line))
        .child(
            div()
                .flex_none()
                .w(px(160.0))
                .text_size(px(13.0))
                .line_height(px(20.0))
                .text_color(pal.text_2)
                .child(label.into()),
        )
}

/// Top-aligned key-value row for multi-line forms inside `settings_card`.
pub fn kv_row_top(
    label: impl Into<SharedString>,
    first: bool,
    pal: &AtelierPalette,
) -> Div {
    h_flex()
        .flex_none()
        .w_full()
        .min_h(px(52.0))
        .px(px(16.0))
        .py(px(12.0))
        .gap(px(16.0))
        .items_start()
        .when(!first, |el| el.border_t_1().border_color(pal.line))
        .child(
            div()
                .flex_none()
                .w(px(160.0))
                .pt(px(6.0))
                .text_size(px(13.0))
                .line_height(px(20.0))
                .text_color(pal.text_2)
                .child(label.into()),
        )
}

/// Quiet 12px section sub-heading above secondary settings cards.
pub fn sub_heading(label: impl Into<SharedString>, pal: &AtelierPalette) -> Div {
    div()
        .flex_none()
        .mt(px(28.0))
        .mb(px(12.0))
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(pal.text_3)
        .child(label.into())
}

/// Quiet v3 select/cycle trigger pill (`.sel`, h=28px, radius 6px, trailing `ChevronsUpDown`).
pub fn select_btn(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let hover_bg = pal.raise_2;
    h_flex()
        .id(id)
        .flex_none()
        .h(dim::BTN_H)
        .pl(px(10.0))
        .pr(px(8.0))
        .gap(px(8.0))
        .items_center()
        .rounded(dim::RAD_BTN)
        .bg(pal.raise)
        .border_1()
        .border_color(pal.line)
        .text_size(px(13.0))
        .line_height(px(20.0))
        .text_color(pal.text_1)
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .child(div().whitespace_nowrap().child(label.into()))
        .child(icon_14(Icon::ChevronsUpDown, pal.text_3))
}

/// Borderless, zero-padding single-line `Input` for embedding inside composite containers
/// (search bars, command palette, parameter strips). Clears `gpui-component`'s default
/// `Size::Medium` padding (`px(12)/py(8)`) and height (`h_8()`) so text is never clipped
/// or double-padded.
pub fn bare_input(inp: &Entity<InputState>) -> Input {
    Input::new(inp)
        .appearance(false)
        .p_0()
        .h_full()
        .text_size(px(13.0))
        .line_height(px(20.0))
}

/// Flex-safe wrapper around `bare_input` that stretches vertically inside composite bars.
pub fn bare_input_slot(inp: &Entity<InputState>) -> Div {
    h_flex()
        .flex_1()
        .min_w_0()
        .h_full()
        .items_center()
        .child(bare_input(inp))
}

/// Borderless, zero-padding multi-line `Input` for custom draft wrappers (SQL / Compose Bar).
pub fn bare_textarea(inp: &Entity<InputState>, mono: bool) -> Input {
    let mut el = Input::new(inp)
        .appearance(false)
        .p_0()
        .h_full()
        .text_size(px(13.0))
        .line_height(px(22.0));
    if mono {
        el = el.font_family(mono_font_family());
    }
    el
}

/// Standard v3 single-line input (`h=32px`, `radius=8px`, `13/20px` text) with native
/// `gpui-component` brass focus ring (`theme.colors.ring = pal.accent`) and zero double-padding.
pub fn v3_input(inp: &Entity<InputState>, bg: Hsla, mono: bool) -> Input {
    let mut el = Input::new(inp)
        .appearance(true)
        .h(px(32.0))
        .px(px(10.0))
        .py_0()
        .rounded(dim::RAD_ROW)
        .bg(bg)
        .text_size(px(13.0))
        .line_height(px(20.0));
    if mono {
        el = el.font_family(mono_font_family());
    }
    el
}

/// Compact v3 single-line input (`h=28px`, `radius=6px`, `13/20px` text) for dense toolbars,
/// inline cell editors, and sidebar forms, with native brass focus ring.
pub fn v3_input_sm(inp: &Entity<InputState>, bg: Hsla, mono: bool) -> Input {
    let mut el = Input::new(inp)
        .appearance(true)
        .h(px(28.0))
        .px(px(8.0))
        .py_0()
        .rounded(dim::RAD_BTN)
        .bg(bg)
        .text_size(px(13.0))
        .line_height(px(20.0));
    if mono {
        el = el.font_family(mono_font_family());
    }
    el
}

/// Standard v3 multi-line textarea (`radius=12px`, `p=12px`, `13/22px` text) with native
/// brass focus ring and clean edge-aligned scrollbar.
pub fn v3_textarea(inp: &Entity<InputState>, bg: Hsla, mono: bool) -> Input {
    let mut el = Input::new(inp)
        .appearance(true)
        .h_full()
        .p(px(12.0))
        .rounded(dim::RAD_CARD)
        .bg(bg)
        .text_size(px(13.0))
        .line_height(px(22.0));
    if mono {
        el = el.font_family(mono_font_family());
    }
    el
}

/// Standard 32px sidebar search/filter capsule (`.filter`) matching `docs/design/src/app.css`.
pub fn sidebar_filter_box(inp: &Entity<InputState>, pal: &AtelierPalette) -> Div {
    h_flex()
        .flex_none()
        .mx(px(12.0))
        .mt(px(4.0))
        .mb(px(8.0))
        .h(px(32.0))
        .px(px(8.0))
        .gap(px(8.0))
        .items_center()
        .rounded(dim::RAD_ROW)
        .bg(pal.raise)
        .child(icon_16(Icon::Search, pal.text_3))
        .child(bare_input_slot(inp))
}

/// Quiet active-project filter bar shared by Knowledge, SSH, Database, and RDP sidebars.
pub fn sidebar_project_filter_row(
    id: impl Into<ElementId>,
    project_label: impl Into<SharedString>,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let hover_bg = pal.raise_2;
    h_flex()
        .id(id)
        .flex_none()
        .w_full()
        .h(px(28.0))
        .px(px(8.0))
        .gap(px(6.0))
        .items_center()
        .rounded(dim::RAD_ROW)
        .bg(pal.raise)
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(pal.text_2)
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .child(icon_12(Icon::Folder, pal.text_3))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .child(format!("项目 · {}", project_label.into())),
        )
        .child(icon_12(Icon::X, pal.text_3))
}

/// Cycles a project selection through `None -> projects[0] -> ... -> projects[n-1] -> None`.
pub fn cycle_project_id(
    current: Option<&str>,
    projects: &[atelier_host_core::ProjectInfo],
) -> Option<String> {
    if projects.is_empty() {
        return None;
    }
    match current.map(str::trim).filter(|s| !s.is_empty()) {
        None => projects.first().map(|p| p.id.clone()),
        Some(cur) => match projects.iter().position(|p| p.id.eq_ignore_ascii_case(cur)) {
            Some(idx) => projects.get(idx + 1).map(|p| p.id.clone()),
            None => projects.first().map(|p| p.id.clone()),
        },
    }
}
