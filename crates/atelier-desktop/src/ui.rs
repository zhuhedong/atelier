//! Atelier Design System v3 — Reusable UI Primitives.
//!
//! Quiet, borderless rows, ink primary buttons, 2px production ticks, 6px status dots,
//! keycaps, brass toggle switches, segmented controls, and pencil-draft badges.
//! Directly implements the component vocabulary from `docs/design/src/app.css`.

use crate::icons::{Icon, icon_12, icon_14, icon_16, icon_16_hover};
use crate::theme::{AtelierPalette, dim, mono_font_family, palette};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::input::{Input, InputState};
use gpui_component::menu::{ContextMenuExt as _, PopupMenu};
use gpui_component::popover::Popover;
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::tooltip::Tooltip;
use gpui_component::{Selectable, h_flex, v_flex};
use std::path::PathBuf;
use std::rc::Rc;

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
    v3_btn_state(id, label, leading_icon, kind, large, false, pal)
}

/// Builds an Atelier v3 button with explicit `disabled` styling (no hover wash, default cursor).
pub fn v3_btn_state(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    leading_icon: Option<Icon>,
    kind: BtnKind,
    large: bool,
    disabled: bool,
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
        .text_color(fg);

    if disabled {
        el = el.opacity(0.45).cursor_default();
    } else {
        el = el.cursor_pointer().hover(move |s| s.bg(hover_bg));
    }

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

/// Builds a simple Atelier v3 tooltip closure for GPUI `.tooltip(...)`.
pub fn tip(text: impl Into<SharedString>) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text: SharedString = text.into();
    move |window, cx| Tooltip::new(text.clone()).build(window, cx)
}

/// Builds an Atelier v3 tooltip closure showing a label and an optional keyboard shortcut cap.
pub fn tip_kbd(
    text: impl Into<SharedString>,
    shortcut: &'static str,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text: SharedString = text.into();
    move |window, cx| {
        let text_inner = text.clone();
        Tooltip::element(move |_window, cx| {
            let pal = palette(cx);
            h_flex()
                .gap(px(8.0))
                .items_center()
                .child(
                    div()
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_1)
                        .whitespace_nowrap()
                        .child(text_inner.clone()),
                )
                .child(kbd(shortcut, &pal))
        })
        .build(window, cx)
    }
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

/// 28×28 icon-only square button with a hover tooltip (and optional shortcut keycap).
pub fn icon_btn_tip(
    id: impl Into<ElementId>,
    icon: Icon,
    active: bool,
    tooltip: impl Into<SharedString>,
    shortcut: Option<&'static str>,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let btn = icon_btn(id, icon, active, pal);
    if let Some(sc) = shortcut {
        btn.tooltip(tip_kbd(tooltip, sc))
    } else {
        btn.tooltip(tip(tooltip))
    }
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
#[allow(dead_code)]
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

// ============================================================================
// Real Popover Dropdown Menus, Right-Click Context Menus, File Pickers, Splitters
// ============================================================================

/// Option descriptor for `v3_select` / `v3_select_ghost` real popover dropdown menus.
#[derive(Clone)]
pub struct DropdownItem<V: Clone + 'static> {
    pub value: V,
    pub label: SharedString,
    pub meta: Option<SharedString>,
    pub icon: Option<Icon>,
    pub selected: bool,
    pub danger: bool,
}

impl<V: Clone + 'static> DropdownItem<V> {
    pub fn new(value: V, label: impl Into<SharedString>, selected: bool) -> Self {
        Self {
            value,
            label: label.into(),
            meta: None,
            icon: None,
            selected,
            danger: false,
        }
    }

    pub fn meta(mut self, meta: impl Into<SharedString>) -> Self {
        self.meta = Some(meta.into());
        self
    }

    pub fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    #[allow(dead_code)]
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
}

#[derive(IntoElement)]
struct SelectTriggerPill {
    label: SharedString,
    selected: bool,
    ghost: bool,
    max_w: Option<Pixels>,
    pal: AtelierPalette,
}

impl Selectable for SelectTriggerPill {
    fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    fn is_selected(&self) -> bool {
        self.selected
    }
}

impl RenderOnce for SelectTriggerPill {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let pal = self.pal;
        if self.ghost {
            let hover_bg = pal.raise;
            let bg = if self.selected {
                pal.raise
            } else {
                Hsla::transparent_black()
            };
            h_flex()
                .flex_none()
                .h(dim::BTN_H)
                .px(px(8.0))
                .gap(px(4.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .bg(bg)
                .text_size(px(13.0))
                .line_height(px(20.0))
                .text_color(if self.selected { pal.text_1 } else { pal.text_2 })
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .when_some(self.max_w, |el, mw| el.max_w(mw))
                .child(div().min_w_0().truncate().child(self.label))
                .child(icon_14(Icon::ChevronsUpDown, pal.text_3))
        } else {
            let hover_bg = pal.raise_2;
            let bg = if self.selected { pal.raise_2 } else { pal.raise };
            let border = if self.selected { pal.accent_border } else { pal.line };
            h_flex()
                .flex_none()
                .h(dim::BTN_H)
                .pl(px(10.0))
                .pr(px(8.0))
                .gap(px(8.0))
                .items_center()
                .rounded(dim::RAD_BTN)
                .bg(bg)
                .border_1()
                .border_color(border)
                .text_size(px(13.0))
                .line_height(px(20.0))
                .text_color(pal.text_1)
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .when_some(self.max_w, |el, mw| el.max_w(mw))
                .child(div().min_w_0().truncate().child(self.label))
                .child(icon_14(Icon::ChevronsUpDown, pal.text_3))
        }
    }
}

/// Real Atelier v3 Popover dropdown select menu (replaces blind click-to-cycle `select_btn`).
pub fn v3_select<V, T>(
    id: impl Into<ElementId>,
    current_label: impl Into<SharedString>,
    items: Vec<DropdownItem<V>>,
    pal: &AtelierPalette,
    cx: &Context<T>,
    on_select: impl Fn(&mut T, V, &mut Window, &mut Context<T>) + 'static,
) -> Popover
where
    V: Clone + 'static,
    T: 'static,
{
    v3_select_styled(id, current_label, items, false, None, Corner::TopLeft, pal, cx, on_select)
}

/// Ghost-style inline Popover dropdown select menu (e.g., Launcher project selector).
pub fn v3_select_ghost<V, T>(
    id: impl Into<ElementId>,
    current_label: impl Into<SharedString>,
    items: Vec<DropdownItem<V>>,
    pal: &AtelierPalette,
    cx: &Context<T>,
    on_select: impl Fn(&mut T, V, &mut Window, &mut Context<T>) + 'static,
) -> Popover
where
    V: Clone + 'static,
    T: 'static,
{
    v3_select_styled(id, current_label, items, true, None, Corner::TopLeft, pal, cx, on_select)
}

/// Configurable Atelier v3 Popover dropdown menu with optional ghost styling, max trigger width,
/// and anchor corner.
#[allow(clippy::too_many_arguments)]
pub fn v3_select_styled<V, T>(
    id: impl Into<ElementId>,
    current_label: impl Into<SharedString>,
    items: Vec<DropdownItem<V>>,
    ghost: bool,
    max_trigger_w: Option<Pixels>,
    anchor: Corner,
    pal: &AtelierPalette,
    cx: &Context<T>,
    on_select: impl Fn(&mut T, V, &mut Window, &mut Context<T>) + 'static,
) -> Popover
where
    V: Clone + 'static,
    T: 'static,
{
    let pal_copy = *pal;
    let weak = cx.entity().downgrade();
    let on_select = Rc::new(on_select);
    let trigger = SelectTriggerPill {
        label: current_label.into(),
        selected: false,
        ghost,
        max_w: max_trigger_w,
        pal: pal_copy,
    };

    Popover::new(id)
        .anchor(anchor)
        .p(px(4.0))
        .min_w(px(184.0))
        .max_w(px(320.0))
        .bg(pal_copy.bg_2)
        .border_1()
        .border_color(pal_copy.line_2)
        .rounded(dim::RAD_ROW)
        .shadow_lg()
        .trigger(trigger)
        .content(move |_state, _window, pop_cx| {
            let pop_entity = pop_cx.entity().clone();
            let mut list = v_flex()
                .id("dd-items-scroll")
                .w_full()
                .max_h(px(268.0))
                .gap(px(2.0))
                .overflow_y_scrollbar();

            if items.is_empty() {
                list = list.child(
                    div()
                        .px(px(10.0))
                        .py(px(8.0))
                        .text_size(px(12.0))
                        .text_color(pal_copy.text_3)
                        .child("暂无可选项"),
                );
            } else {
                for (ix, item) in items.iter().enumerate() {
                    let val = item.value.clone();
                    let weak_item = weak.clone();
                    let cb = on_select.clone();
                    let pop_close = pop_entity.clone();
                    let hover_bg = if item.selected {
                        pal_copy.raise_2
                    } else {
                        pal_copy.raise
                    };
                    let row_bg = if item.selected {
                        pal_copy.raise_2
                    } else {
                        Hsla::transparent_black()
                    };
                    let fg = if item.danger {
                        pal_copy.danger
                    } else if item.selected {
                        pal_copy.text_1
                    } else {
                        pal_copy.text_2
                    };
                    let ic_col = if item.danger {
                        pal_copy.danger
                    } else if item.selected {
                        pal_copy.text_2
                    } else {
                        pal_copy.text_3
                    };

                    list = list.child(
                        h_flex()
                            .id(("dd-opt", ix))
                            .flex_none()
                            .w_full()
                            .min_h(px(30.0))
                            .px(px(8.0))
                            .gap(px(8.0))
                            .items_center()
                            .rounded(dim::RAD_BTN)
                            .bg(row_bg)
                            .text_size(px(13.0))
                            .line_height(px(20.0))
                            .text_color(fg)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover_bg))
                            .on_click(move |_, window, cx| {
                                cx.stop_propagation();
                                let _ = weak_item.update(cx, |entity, cx| {
                                    cb(entity, val.clone(), window, cx);
                                });
                                pop_close.update(cx, |s, cx| s.dismiss(window, cx));
                            })
                            .when_some(item.icon, |el, ic| el.child(icon_14(ic, ic_col)))
                            .child(div().flex_1().min_w_0().truncate().child(item.label.clone()))
                            .when_some(item.meta.clone(), |el, m| {
                                el.child(
                                    div()
                                        .flex_none()
                                        .pl(px(6.0))
                                        .font_family(mono_font_family())
                                        .text_size(px(11.0))
                                        .text_color(pal_copy.text_3)
                                        .child(m),
                                )
                            })
                            .when(item.selected, |el| {
                                el.child(icon_14(Icon::Check, pal_copy.accent_ink))
                            }),
                    );
                }
            }
            list
        })
}

/// Wraps a full-width list/sidebar row in a uniquely keyed right-click `ContextMenu`.
pub fn with_context_menu<E: ParentElement + Styled + IntoElement + 'static>(
    id: impl Into<ElementId>,
    element: E,
    builder: impl Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .w_full()
        .child(element.context_menu(builder))
}

/// Wraps an inline element (such as a top tab) in a uniquely keyed right-click `ContextMenu`.
pub fn with_context_menu_inline<E: ParentElement + Styled + IntoElement + 'static>(
    id: impl Into<ElementId>,
    element: E,
    builder: impl Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu + 'static,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex_shrink()
        .min_w_0()
        .child(element.context_menu(builder))
}

/// Opens a native OS single-file picker and invokes `on_pick` on entity `T` if a file is chosen.
pub fn pick_file_for<T: 'static>(
    prompt: &'static str,
    window: &mut Window,
    cx: &mut Context<T>,
    on_pick: impl FnOnce(&mut T, PathBuf, &mut Window, &mut Context<T>) + 'static,
) {
    let rx = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: Some(prompt.into()),
    });
    cx.spawn_in(window, async move |weak, cx| {
        if let Ok(Ok(Some(paths))) = rx.await
            && let Some(first) = paths.into_iter().next()
        {
            let _ = weak.update_in(cx, |entity, window, cx| {
                on_pick(entity, first, window, cx);
            });
        }
    })
    .detach();
}

/// Opens a native OS directory picker and invokes `on_pick` on entity `T` if a folder is chosen.
pub fn pick_directory_for<T: 'static>(
    prompt: &'static str,
    window: &mut Window,
    cx: &mut Context<T>,
    on_pick: impl FnOnce(&mut T, PathBuf, &mut Window, &mut Context<T>) + 'static,
) {
    let rx = cx.prompt_for_paths(PathPromptOptions {
        files: false,
        directories: true,
        multiple: false,
        prompt: Some(prompt.into()),
    });
    cx.spawn_in(window, async move |weak, cx| {
        if let Ok(Ok(Some(paths))) = rx.await
            && let Some(first) = paths.into_iter().next()
        {
            let _ = weak.update_in(cx, |entity, window, cx| {
                on_pick(entity, first, window, cx);
            });
        }
    })
    .detach();
}

/// Opens a native OS Save-As dialog and invokes `on_pick` on entity `T` if a path is chosen.
pub fn pick_save_file_for<T: 'static>(
    directory: PathBuf,
    suggested_name: Option<String>,
    window: &mut Window,
    cx: &mut Context<T>,
    on_pick: impl FnOnce(&mut T, PathBuf, &mut Window, &mut Context<T>) + 'static,
) {
    let dir = if directory.is_dir() {
        directory
    } else {
        directory
            .parent()
            .filter(|p| p.is_dir())
            .map(|p| p.to_path_buf())
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let rx = cx.prompt_for_new_path(&dir, suggested_name.as_deref());
    cx.spawn_in(window, async move |weak, cx| {
        if let Ok(Ok(Some(path))) = rx.await {
            let _ = weak.update_in(cx, |entity, window, cx| {
                on_pick(entity, path, window, cx);
            });
        }
    })
    .detach();
}

/// Quiet 28×28 folder-open icon button with tooltip for native OS file/directory browsing.
pub fn browse_icon_btn(
    id: impl Into<ElementId>,
    tooltip_text: impl Into<SharedString>,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    icon_btn_tip(id, Icon::FolderOpen, false, tooltip_text, None, pal)
}

/// Draggable vertical splitter divider (separates left & right horizontal panes).
/// 5px hit target with centered 1px hairline that highlights in brass on hover/drag.
pub fn resize_divider_v(
    id: impl Into<ElementId>,
    active: bool,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let elem_id: ElementId = id.into();
    let grp: SharedString = format!("res-v-{elem_id:?}").into();
    let line_col = if active { pal.accent } else { pal.line };
    let hover_col = pal.accent_border;
    div()
        .id(elem_id)
        .group(grp.clone())
        .flex()
        .flex_none()
        .w(px(5.0))
        .mx(px(-2.0))
        .h_full()
        .items_center()
        .justify_center()
        .cursor_col_resize()
        .child(
            div()
                .w(if active { px(2.0) } else { px(1.0) })
                .h_full()
                .bg(line_col)
                .group_hover(grp, move |s| s.w(px(2.0)).bg(hover_col)),
        )
}

/// Draggable horizontal splitter divider (separates top & bottom vertical panes).
/// 5px hit target with centered 1px hairline that highlights in brass on hover/drag.
pub fn resize_divider_h(
    id: impl Into<ElementId>,
    active: bool,
    pal: &AtelierPalette,
) -> Stateful<Div> {
    let elem_id: ElementId = id.into();
    let grp: SharedString = format!("res-h-{elem_id:?}").into();
    let line_col = if active { pal.accent } else { pal.line };
    let hover_col = pal.accent_border;
    div()
        .id(elem_id)
        .group(grp.clone())
        .flex()
        .flex_none()
        .h(px(5.0))
        .my(px(-2.0))
        .w_full()
        .items_center()
        .justify_center()
        .cursor_row_resize()
        .child(
            div()
                .h(if active { px(2.0) } else { px(1.0) })
                .w_full()
                .bg(line_col)
                .group_hover(grp, move |s| s.h(px(2.0)).bg(hover_col)),
        )
}

/// Reads the currently highlighted selection from a `gpui-component` `InputState`,
/// returning `None` when the caret has no selection (empty range).
pub fn read_selected_text(
    inp: &Entity<InputState>,
    window: &mut Window,
    cx: &mut App,
) -> Option<String> {
    inp.update(cx, |state, cx| {
        let sel = state.selected_text_range(true, window, cx)?;
        if sel.range.is_empty() {
            return None;
        }
        let mut adjusted = None;
        let text = state.text_for_range(sel.range, &mut adjusted, window, cx)?;
        (!text.is_empty()).then_some(text)
    })
}

/// Wraps the current selection in `inp` with `prefix` and `suffix` (e.g., `**` / `**` for Markdown bold),
/// or inserts `prefix + placeholder + suffix` when nothing is selected.
pub fn wrap_selected_text(
    inp: &Entity<InputState>,
    prefix: &str,
    suffix: &str,
    placeholder: &str,
    window: &mut Window,
    cx: &mut App,
) {
    inp.update(cx, |state, cx| {
        let sel = state.selected_text_range(false, window, cx);
        let range = sel.map(|s| s.range);
        let selected = range
            .clone()
            .filter(|r| !r.is_empty())
            .and_then(|r| {
                let mut adjusted = None;
                state.text_for_range(r, &mut adjusted, window, cx)
            });
        let replacement = match selected {
            Some(sel_txt) => {
                if sel_txt.starts_with(prefix)
                    && sel_txt.ends_with(suffix)
                    && sel_txt.len() >= prefix.len() + suffix.len()
                {
                    sel_txt[prefix.len()..sel_txt.len() - suffix.len()].to_string()
                } else {
                    format!("{prefix}{sel_txt}{suffix}")
                }
            }
            None => format!("{prefix}{placeholder}{suffix}"),
        };
        state.replace_text_in_range(range, &replacement, window, cx);
    });
}
