//! Rich Markdown parsing & GPUI rendering for Knowledge Hub:
//! - Structured blocks with source line numbers (`LocatedMdBlock`) for TOC/citation jumping
//! - Merged multi-line blockquotes, nested list indentation, interactive task checkboxes,
//!   EOF unclosed fence preservation, Markdown tables, and safe local image resolution
//! - `InteractiveText` clickable `[[wikilinks]]`, `[label](url)`, and bare `https://` links
//! - Inline bold, italic, bold-italic, strikethrough, inline code, and 5-color highlight washes
//! - Live-parameterized Runbook cards & one-click copyable code blocks

use super::ReaderTextSelection;
use crate::app::AtelierApp;
use crate::icons::{Icon, icon_12, icon_14, icon_16};
use crate::theme::{AtelierPalette, dim, mono_font_family};
use crate::ui::{BtnKind, v3_btn};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use gpui_component::scroll::ScrollableElement;
use gpui_component::{h_flex, v_flex};
use mod_knowledge::model::{ExecutableSnippet, Highlight, HighlightColor};
use std::collections::BTreeMap;
use std::ops::Range;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdBlock {
    Heading {
        level: u8,
        text: String,
    },
    Paragraph(String),
    Quote(String),
    ListItem {
        depth: u8,
        text: String,
    },
    OrderedListItem {
        depth: u8,
        num: String,
        text: String,
    },
    TaskItem {
        depth: u8,
        checked: bool,
        text: String,
        line_idx: usize,
    },
    HorizontalRule,
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Code {
        lang: String,
        code: String,
    },
    RunbookBlock {
        target_app: String,
        title: String,
        code: String,
        confirm_required: bool,
        params: BTreeMap<String, String>,
    },
    Image {
        alt: String,
        src: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedMdBlock {
    pub start_line: u32,
    pub block: MdBlock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InlineTarget {
    Wikilink(String),
    ExternalUrl(String),
}

pub fn highlight_wash_and_ink(color: HighlightColor, pal: &AtelierPalette) -> (Hsla, Hsla) {
    match color {
        HighlightColor::Yellow => (pal.hl_yellow, pal.hl_yellow_ink),
        HighlightColor::Green => (pal.hl_green, pal.hl_green_ink),
        HighlightColor::Blue => (pal.hl_blue, pal.hl_blue_ink),
        HighlightColor::Pink => (pal.hl_pink, pal.hl_pink_ink),
        HighlightColor::Purple => (pal.hl_purple, pal.hl_purple_ink),
    }
}

/// Parses `key=val` parameter overrides separated by `,`, `;`, or newlines.
pub fn parse_param_overrides(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for part in raw.split([',', ';', '\n']) {
        if let Some((k, v)) = part.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if !k.is_empty() {
                out.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    out
}

/// Strips inline Markdown formatting (`**`, `*`, `~~`, `` ` ``, `[[...|...]]`, `[label](url)`)
/// to produce clean visible text for reliable highlight matching across formatted spans.
pub fn strip_inline_markdown(raw: &str) -> String {
    let pal = AtelierPalette::dark();
    let (visible, _, _) = parse_inline_markdown_with_links(raw, &[], &pal);
    visible
}

/// Parses inline Markdown into visible text, GPUI `HighlightStyle` runs, and clickable link targets.
#[allow(clippy::type_complexity)]
pub fn parse_inline_markdown_with_links(
    raw: &str,
    highlights: &[&Highlight],
    pal: &AtelierPalette,
) -> (
    String,
    Vec<(Range<usize>, HighlightStyle)>,
    Vec<(Range<usize>, InlineTarget)>,
) {
    let mut visible = String::with_capacity(raw.len());
    let mut runs: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    let mut links: Vec<(Range<usize>, InlineTarget)> = Vec::new();
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Inline code: `...`
        if bytes[i] == b'`'
            && let Some(rel_end) = raw[i + 1..].find('`')
            && rel_end > 0
        {
            let inner = &raw[i + 1..i + 1 + rel_end];
            let start = visible.len();
            visible.push(' ');
            visible.push_str(inner);
            visible.push(' ');
            let end = visible.len();
            runs.push((
                start..end,
                HighlightStyle {
                    color: Some(pal.text_1),
                    background_color: Some(pal.raise_2),
                    ..Default::default()
                },
            ));
            i = i + 2 + rel_end;
            continue;
        }

        // Bold + Italic: ***...***
        if i + 2 < len
            && bytes[i] == b'*'
            && bytes[i + 1] == b'*'
            && bytes[i + 2] == b'*'
            && let Some(rel_end) = raw[i + 3..].find("***")
            && rel_end > 0
        {
            let inner = &raw[i + 3..i + 3 + rel_end];
            let start = visible.len();
            visible.push_str(inner);
            let end = visible.len();
            runs.push((
                start..end,
                HighlightStyle {
                    font_weight: Some(FontWeight::SEMIBOLD),
                    font_style: Some(FontStyle::Italic),
                    ..Default::default()
                },
            ));
            i = i + 6 + rel_end;
            continue;
        }

        // Bold: **...**
        if i + 1 < len
            && bytes[i] == b'*'
            && bytes[i + 1] == b'*'
            && let Some(rel_end) = raw[i + 2..].find("**")
            && rel_end > 0
        {
            let inner = &raw[i + 2..i + 2 + rel_end];
            let start = visible.len();
            visible.push_str(inner);
            let end = visible.len();
            runs.push((
                start..end,
                HighlightStyle {
                    font_weight: Some(FontWeight::SEMIBOLD),
                    ..Default::default()
                },
            ));
            i = i + 4 + rel_end;
            continue;
        }

        // Strikethrough: ~~...~~
        if i + 1 < len
            && bytes[i] == b'~'
            && bytes[i + 1] == b'~'
            && let Some(rel_end) = raw[i + 2..].find("~~")
            && rel_end > 0
        {
            let inner = &raw[i + 2..i + 2 + rel_end];
            let start = visible.len();
            visible.push_str(inner);
            let end = visible.len();
            runs.push((
                start..end,
                HighlightStyle {
                    color: Some(pal.text_3),
                    strikethrough: Some(StrikethroughStyle {
                        thickness: px(1.0),
                        color: Some(pal.text_3),
                    }),
                    ..Default::default()
                },
            ));
            i = i + 4 + rel_end;
            continue;
        }

        // Wikilink: [[target]] or [[target|alias]]
        if i + 1 < len
            && bytes[i] == b'['
            && bytes[i + 1] == b'['
            && let Some(rel_end) = raw[i + 2..].find("]]")
            && rel_end > 0
        {
            let inner = &raw[i + 2..i + 2 + rel_end];
            let (target, display) = match inner.split_once('|') {
                Some((t, a)) => (t.trim(), a.trim()),
                None => (inner.trim(), inner.trim()),
            };
            let start = visible.len();
            visible.push_str(display);
            let end = visible.len();
            runs.push((
                start..end,
                HighlightStyle {
                    color: Some(pal.text_1),
                    underline: Some(UnderlineStyle {
                        thickness: px(1.0),
                        color: Some(pal.line_2),
                        wavy: false,
                    }),
                    ..Default::default()
                },
            ));
            if !target.is_empty() {
                links.push((start..end, InlineTarget::Wikilink(target.to_owned())));
            }
            i = i + 4 + rel_end;
            continue;
        }

        // Markdown link: [label](url) — reject labels containing `[` or newlines so `[note] ... [site](url)` never merges!
        if bytes[i] == b'['
            && let Some(close_br) = raw[i + 1..].find("](")
        {
            let label = &raw[i + 1..i + 1 + close_br];
            let after_open_paren = i + 1 + close_br + 2;
            if !label.is_empty()
                && !label.contains('[')
                && !label.contains('\n')
                && let Some(close_paren) = find_md_link_url_end(&raw[after_open_paren..])
            {
                let url = raw[after_open_paren..after_open_paren + close_paren].trim();
                let start = visible.len();
                visible.push_str(label);
                let end = visible.len();
                runs.push((
                    start..end,
                    HighlightStyle {
                        color: Some(pal.text_1),
                        underline: Some(UnderlineStyle {
                            thickness: px(1.0),
                            color: Some(pal.line_2),
                            wavy: false,
                        }),
                        ..Default::default()
                    },
                ));
                if is_safe_http_url(url) {
                    links.push((start..end, InlineTarget::ExternalUrl(url.to_owned())));
                }
                i = after_open_paren + close_paren + 1;
                continue;
            }
        }

        // Bare http(s):// auto-link
        if (raw[i..].starts_with("https://") || raw[i..].starts_with("http://"))
            && (i == 0
                || raw[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_whitespace() || matches!(c, '：' | ':' | '(' | '（' | '·')))
        {
            let end_rel = raw[i..]
                .find(|c: char| c.is_whitespace() || matches!(c, ')' | '）' | ']' | '》' | '>' | '"' | '\''))
                .unwrap_or(raw.len() - i);
            let url = raw[i..i + end_rel].trim_end_matches(['.', ',', ';', '。', '，']);
            if url.len() > 10 && is_safe_http_url(url) {
                let start = visible.len();
                visible.push_str(url);
                let end = visible.len();
                runs.push((
                    start..end,
                    HighlightStyle {
                        color: Some(pal.text_2),
                        underline: Some(UnderlineStyle {
                            thickness: px(1.0),
                            color: Some(pal.line_2),
                            wavy: false,
                        }),
                        ..Default::default()
                    },
                ));
                links.push((start..end, InlineTarget::ExternalUrl(url.to_owned())));
                i += url.len();
                continue;
            }
        }

        // Italic: *...*
        if bytes[i] == b'*'
            && (i + 1 >= len || bytes[i + 1] != b'*')
            && let Some(rel_end) = raw[i + 1..].find('*')
            && rel_end > 0
            && !raw[i + 1..i + 1 + rel_end].starts_with(' ')
        {
            let inner = &raw[i + 1..i + 1 + rel_end];
            let start = visible.len();
            visible.push_str(inner);
            let end = visible.len();
            runs.push((
                start..end,
                HighlightStyle {
                    font_style: Some(FontStyle::Italic),
                    ..Default::default()
                },
            ));
            i = i + 2 + rel_end;
            continue;
        }

        let ch = raw[i..].chars().next().unwrap();
        visible.push(ch);
        i += ch.len_utf8();
    }

    // Layer Text-Quote highlight washes cleanly onto visible text without overlapping runs
    let mut hl_matches: Vec<(usize, usize, HighlightColor)> = Vec::new();
    for hl in highlights {
        if hl.quote.is_empty() {
            continue;
        }
        if let Some(pos) = visible.find(&hl.quote) {
            hl_matches.push((pos, pos + hl.quote.len(), hl.color));
        } else {
            let stripped_q = strip_inline_markdown_plain(&hl.quote);
            if !stripped_q.is_empty()
                && let Some(pos) = visible.find(&stripped_q)
            {
                hl_matches.push((pos, pos + stripped_q.len(), hl.color));
            }
        }
    }
    if hl_matches.is_empty() {
        return (visible, runs, links);
    }

    let mut boundaries: Vec<usize> = vec![0, visible.len()];
    for (r, _) in &runs {
        boundaries.push(r.start);
        boundaries.push(r.end);
    }
    for &(s, e, _) in &hl_matches {
        boundaries.push(s);
        boundaries.push(e);
    }
    boundaries.sort_unstable();
    boundaries.dedup();

    let mut merged: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    for win in boundaries.windows(2) {
        let (s, e) = (win[0], win[1]);
        if s >= e || !visible.is_char_boundary(s) || !visible.is_char_boundary(e) {
            continue;
        }
        let mut style = HighlightStyle::default();
        let mut any = false;
        for (r, st) in &runs {
            if r.start <= s && e <= r.end {
                if st.color.is_some() {
                    style.color = st.color;
                }
                if st.font_weight.is_some() {
                    style.font_weight = st.font_weight;
                }
                if st.font_style.is_some() {
                    style.font_style = st.font_style;
                }
                if st.background_color.is_some() {
                    style.background_color = st.background_color;
                }
                if st.underline.is_some() {
                    style.underline = st.underline;
                }
                if st.strikethrough.is_some() {
                    style.strikethrough = st.strikethrough;
                }
                any = true;
            }
        }
        for &(hs, he, color) in &hl_matches {
            if hs <= s && e <= he {
                let (wash, _) = highlight_wash_and_ink(color, pal);
                style.background_color = Some(wash);
                any = true;
                break;
            }
        }
        if any {
            merged.push((s..e, style));
        }
    }
    (visible, merged, links)
}

/// Non-recursive helper to strip raw inline markers from a highlight quote for fallback matching.
fn strip_inline_markdown_plain(s: &str) -> String {
    s.replace("**", "")
        .replace("~~", "")
        .replace("[[", "")
        .replace("]]", "")
        .replace('`', "")
}

/// Backward-compatible wrapper returning `(visible, runs)`.
#[cfg(test)]
pub fn parse_inline_markdown(
    raw: &str,
    highlights: &[&Highlight],
    pal: &AtelierPalette,
) -> (String, Vec<(Range<usize>, HighlightStyle)>) {
    let (vis, runs, _) = parse_inline_markdown_with_links(raw, highlights, pal);
    (vis, runs)
}

/// Only allow `http://` and `https://` for clickable links to prevent arbitrary OS URI execution.
pub fn is_safe_http_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// Finds the closing `)` of a Markdown link URL, allowing balanced nested parentheses
/// (e.g., Wikipedia links like `https://en.wikipedia.org/wiki/Rust_(programming_language)`).
fn find_md_link_url_end(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Some(idx);
                }
                depth -= 1;
            }
            b'\n' | b'\r' => return None,
            _ => {}
        }
    }
    None
}

/// Finds the UTF-8 byte range of the word or CJK run around `byte_idx` for double-click selection.
pub fn word_byte_range_at(text: &str, byte_idx: usize) -> Range<usize> {
    if text.is_empty() {
        return 0..0;
    }
    let mut pos = byte_idx.min(text.len());
    while pos > 0 && !text.is_char_boundary(pos) {
        pos -= 1;
    }
    if pos == text.len() {
        pos = text.char_indices().last().map(|(i, _)| i).unwrap_or(0);
    }
    let classify = |ch: char| -> u8 {
        if ch.is_whitespace() {
            0
        } else if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            1
        } else if ('\u{4E00}'..='\u{9FFF}').contains(&ch)
            || ('\u{3400}'..='\u{4DBF}').contains(&ch)
        {
            2
        } else {
            3
        }
    };
    let Some(cur_ch) = text[pos..].chars().next() else {
        return pos..pos;
    };
    let cls = classify(cur_ch);
    let mut start = pos;
    for (i, ch) in text[..pos].char_indices().rev() {
        if classify(ch) == cls {
            start = i;
        } else {
            break;
        }
    }
    let mut end = pos + cur_ch.len_utf8();
    for (rel, ch) in text[end..].char_indices() {
        if classify(ch) == cls {
            end = pos + cur_ch.len_utf8() + rel + ch.len_utf8();
        } else {
            break;
        }
    }
    start..end
}

/// Custom GPUI `Element` wrapping `StyledText` + `TextLayout` to deliver real mouse-drag
/// character selection, double/triple-click selection, brass selection paint, I-beam/hand cursor,
/// and clickable `[[wikilinks]]` + `https://` links without losing v3 styling.
struct SelectableRichText {
    id: ElementId,
    block_key: String,
    text: SharedString,
    highlights: Vec<(Range<usize>, HighlightStyle)>,
    links: Vec<(Range<usize>, InlineTarget)>,
    selection: Option<Range<usize>>,
    selection_bg: Hsla,
    allow_highlight_toolbar: bool,
    entity: Entity<AtelierApp>,
    styled_text: StyledText,
}

impl SelectableRichText {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: ElementId,
        block_key: String,
        text: SharedString,
        highlights: Vec<(Range<usize>, HighlightStyle)>,
        links: Vec<(Range<usize>, InlineTarget)>,
        selection: Option<Range<usize>>,
        selection_bg: Hsla,
        allow_highlight_toolbar: bool,
        entity: Entity<AtelierApp>,
    ) -> Self {
        let styled_text = StyledText::new(text.clone());
        Self {
            id,
            block_key,
            text,
            highlights,
            links,
            selection,
            selection_bg,
            allow_highlight_toolbar,
            entity,
            styled_text,
        }
    }

    fn link_at(layout: &TextLayout, links: &[(Range<usize>, InlineTarget)], pos: Point<Pixels>) -> Option<InlineTarget> {
        let offset = layout.index_for_position(pos).ok()?;
        links
            .iter()
            .find(|(r, _)| r.contains(&offset))
            .map(|(_, t)| t.clone())
    }

    fn paint_selection_range(
        range: Range<usize>,
        layout: &TextLayout,
        bounds: Bounds<Pixels>,
        bg: Hsla,
        window: &mut Window,
    ) {
        if range.start >= range.end {
            return;
        }
        let Some(start_pos) = layout.position_for_index(range.start) else {
            return;
        };
        let Some(end_pos) = layout.position_for_index(range.end) else {
            return;
        };
        let lh = layout.line_height();
        if (start_pos.y - end_pos.y).abs() < px(1.0) {
            window.paint_quad(quad(
                Bounds::from_corners(start_pos, point(end_pos.x, end_pos.y + lh)),
                px(2.0),
                bg,
                Edges::default(),
                gpui::transparent_black(),
                BorderStyle::default(),
            ));
        } else {
            window.paint_quad(quad(
                Bounds::from_corners(start_pos, point(bounds.right(), start_pos.y + lh)),
                px(2.0),
                bg,
                Edges::default(),
                gpui::transparent_black(),
                BorderStyle::default(),
            ));
            if end_pos.y > start_pos.y + lh {
                window.paint_quad(quad(
                    Bounds::from_corners(
                        point(bounds.left(), start_pos.y + lh),
                        point(bounds.right(), end_pos.y),
                    ),
                    px(0.0),
                    bg,
                    Edges::default(),
                    gpui::transparent_black(),
                    BorderStyle::default(),
                ));
            }
            window.paint_quad(quad(
                Bounds::from_corners(point(bounds.left(), end_pos.y), point(end_pos.x, end_pos.y + lh)),
                px(2.0),
                bg,
                Edges::default(),
                gpui::transparent_black(),
                BorderStyle::default(),
            ));
        }
    }
}

impl IntoElement for SelectableRichText {
    type Element = Self;
    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for SelectableRichText {
    type RequestLayoutState = ();
    type PrepaintState = Hitbox;

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        global_id: Option<&GlobalElementId>,
        inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        self.styled_text = if self.highlights.is_empty() {
            StyledText::new(self.text.clone())
        } else {
            StyledText::new(self.text.clone()).with_highlights(self.highlights.clone())
        };
        let (layout_id, _) =
            self.styled_text
                .request_layout(global_id, inspector_id, window, cx);
        (layout_id, ())
    }

    fn prepaint(
        &mut self,
        id: Option<&GlobalElementId>,
        inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        self.styled_text
            .prepaint(id, inspector_id, bounds, &mut (), window, cx);
        window.insert_hitbox(bounds, HitboxBehavior::Normal)
    }

    fn paint(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        hitbox: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let layout = self.styled_text.layout().clone();
        if let Some(sel) = self.selection.clone() {
            Self::paint_selection_range(sel, &layout, bounds, self.selection_bg, window);
        }
        self.styled_text
            .paint(global_id, None, bounds, &mut (), &mut (), window, cx);

        let mouse_pos = window.mouse_position();
        if Self::link_at(&layout, &self.links, mouse_pos).is_some() {
            window.set_cursor_style(CursorStyle::PointingHand, hitbox);
        } else {
            window.set_cursor_style(CursorStyle::IBeam, hitbox);
        }

        let hb_down = hitbox.clone();
        let layout_down = layout.clone();
        let text_down = self.text.clone();
        let key_down = self.block_key.clone();
        let ent_down = self.entity.clone();
        let allow_hl_down = self.allow_highlight_toolbar;
        window.on_mouse_event(move |ev: &MouseDownEvent, phase, window, cx| {
            if !phase.bubble() || ev.button != MouseButton::Left || !hb_down.is_hovered(window) {
                return;
            }
            let raw_idx = layout_down
                .index_for_position(ev.position)
                .unwrap_or_else(|i| i)
                .min(text_down.len());
            let (anchor, cursor, dragging) = if ev.click_count >= 3 {
                (0, text_down.len(), false)
            } else if ev.click_count == 2 {
                let r = word_byte_range_at(&text_down, raw_idx);
                (r.start, r.end, false)
            } else {
                (raw_idx, raw_idx, true)
            };
            let selected_text = if anchor != cursor {
                let (s, e) = if anchor <= cursor {
                    (anchor, cursor)
                } else {
                    (cursor, anchor)
                };
                text_down.get(s..e).unwrap_or("").to_string()
            } else {
                String::new()
            };
            let key = key_down.clone();
            let pos = ev.position;
            ent_down.update(cx, |app, cx| {
                window.focus(&app.knowledge.reader_focus);
                app.knowledge.reader_sel = Some(ReaderTextSelection {
                    block_key: key,
                    anchor,
                    cursor,
                    dragging,
                    text: selected_text,
                    anchor_pos: pos,
                    allow_highlight: allow_hl_down,
                });
                cx.notify();
            });
            cx.stop_propagation();
        });

        let layout_move = layout.clone();
        let text_move = self.text.clone();
        let key_move = self.block_key.clone();
        let ent_move = self.entity.clone();
        window.on_mouse_event(move |ev: &MouseMoveEvent, phase, _window, cx| {
            if !phase.bubble() {
                return;
            }
            let is_this_dragging = ent_move
                .read(cx)
                .knowledge
                .reader_sel
                .as_ref()
                .is_some_and(|s| s.dragging && s.block_key == key_move);
            if !is_this_dragging {
                return;
            }
            let cur_idx = layout_move
                .index_for_position(ev.position)
                .unwrap_or_else(|i| i)
                .min(text_move.len());
            let pos = ev.position;
            ent_move.update(cx, |app, cx| {
                if let Some(sel) = app.knowledge.reader_sel.as_mut()
                    && sel.dragging
                    && sel.block_key == key_move
                    && sel.cursor != cur_idx
                {
                    sel.cursor = cur_idx;
                    let r = sel.ordered_range();
                    sel.text = text_move.get(r).unwrap_or("").to_string();
                    sel.anchor_pos = pos;
                    cx.notify();
                }
            });
        });

        let layout_up = layout;
        let links_up = self.links.clone();
        let key_up = self.block_key.clone();
        let ent_up = self.entity.clone();
        window.on_mouse_event(move |ev: &MouseUpEvent, phase, window, cx| {
            if !phase.bubble() || ev.button != MouseButton::Left {
                return;
            }
            let is_this_dragging = ent_up
                .read(cx)
                .knowledge
                .reader_sel
                .as_ref()
                .is_some_and(|s| s.dragging && s.block_key == key_up);
            if !is_this_dragging {
                return;
            }
            let mut clicked_link: Option<InlineTarget> = None;
            ent_up.update(cx, |app, cx| {
                if let Some(sel) = app.knowledge.reader_sel.as_mut()
                    && sel.block_key == key_up
                {
                    sel.dragging = false;
                    sel.anchor_pos = ev.position;
                    if !sel.has_non_empty() {
                        app.knowledge.reader_sel = None;
                        clicked_link = Self::link_at(&layout_up, &links_up, ev.position);
                    }
                    cx.notify();
                }
            });
            if let Some(target) = clicked_link {
                match target {
                    InlineTarget::Wikilink(name) => {
                        ent_up.update(cx, |app, cx| {
                            app.knowledge
                                .select_document_by_title_or_id(&name, window, cx);
                            cx.notify();
                        });
                    }
                    InlineTarget::ExternalUrl(url) => {
                        if is_safe_http_url(&url) {
                            cx.open_url(&url);
                        }
                    }
                }
            }
        });
    }
}

/// Snapshot of Knowledge reader/search/selection state passed into Markdown text renderers.
/// Avoids re-entrant `cx.entity().read(cx)` inside `AtelierApp::render` (which panics in GPUI).
#[derive(Clone, Default)]
pub struct ReaderTextCtx {
    pub find_query_lower: String,
    pub active_sel_block: Option<String>,
    pub active_sel_range: Option<std::ops::Range<usize>>,
    pub allow_highlight_toolbar: bool,
}

impl ReaderTextCtx {
    pub fn for_document(ks: &super::KnowledgeViewState, cx: &App) -> Self {
        let find_query_lower = if ks.doc_find_open {
            ks.doc_find_input.read(cx).value().trim().to_lowercase()
        } else {
            String::new()
        };
        let (active_sel_block, active_sel_range) = ks
            .reader_sel
            .as_ref()
            .map(|s| (Some(s.block_key.clone()), Some(s.ordered_range())))
            .unwrap_or((None, None));
        Self {
            find_query_lower,
            active_sel_block,
            active_sel_range,
            allow_highlight_toolbar: ks.pane_mode == super::KnowledgePaneMode::Reader,
        }
    }

    pub fn for_rag(ks: &super::KnowledgeViewState) -> Self {
        let (active_sel_block, active_sel_range) = ks
            .reader_sel
            .as_ref()
            .map(|s| (Some(s.block_key.clone()), Some(s.ordered_range())))
            .unwrap_or((None, None));
        Self {
            find_query_lower: String::new(),
            active_sel_block,
            active_sel_range,
            allow_highlight_toolbar: false,
        }
    }

    pub fn selection_for(&self, block_key: &str) -> Option<std::ops::Range<usize>> {
        if self.active_sel_block.as_deref() == Some(block_key) {
            self.active_sel_range.clone()
        } else {
            None
        }
    }
}

/// Finds all case-insensitive match byte ranges in `haystack` safely respecting UTF-8 boundaries.
fn find_case_insensitive_byte_ranges(
    haystack: &str,
    needle_lower: &str,
) -> Vec<std::ops::Range<usize>> {
    if needle_lower.is_empty() || haystack.is_empty() {
        return Vec::new();
    }
    let hay_lower = haystack.to_lowercase();
    if hay_lower.len() == haystack.len() {
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(rel) = hay_lower[from..].find(needle_lower) {
            let s = from + rel;
            let e = s + needle_lower.len();
            if haystack.is_char_boundary(s) && haystack.is_char_boundary(e) {
                out.push(s..e);
            }
            from = e.max(from + 1);
            while from < hay_lower.len() && !hay_lower.is_char_boundary(from) {
                from += 1;
            }
            if from >= hay_lower.len() {
                break;
            }
        }
        return out;
    }
    let mut lower_buf = String::with_capacity(haystack.len());
    let mut map: Vec<usize> = Vec::with_capacity(haystack.len() + 1);
    for (orig_b, ch) in haystack.char_indices() {
        for lc in ch.to_lowercase() {
            for _ in 0..lc.len_utf8() {
                map.push(orig_b);
            }
            lower_buf.push(lc);
        }
    }
    map.push(haystack.len());
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = lower_buf[from..].find(needle_lower) {
        let ls = from + rel;
        let le = ls + needle_lower.len();
        let s = map[ls];
        let e = map[le];
        if s < e && haystack.is_char_boundary(s) && haystack.is_char_boundary(e) {
            out.push(s..e);
        }
        from = le.max(from + 1);
        while from < lower_buf.len() && !lower_buf.is_char_boundary(from) {
            from += 1;
        }
        if from >= lower_buf.len() {
            break;
        }
    }
    out
}

/// Overlays `ov` with `overlay_style` onto sorted, non-overlapping GPUI `StyledText` highlight runs.
fn overlay_highlight_range(
    runs: &mut Vec<(std::ops::Range<usize>, HighlightStyle)>,
    ov: std::ops::Range<usize>,
    overlay_style: HighlightStyle,
) {
    if ov.start >= ov.end {
        return;
    }
    let old = std::mem::take(runs);
    let mut out: Vec<(std::ops::Range<usize>, HighlightStyle)> = Vec::with_capacity(old.len() + 2);
    let mut cursor = ov.start;
    for (r, st) in old {
        if r.end <= ov.start || r.start >= ov.end {
            if r.start >= ov.end && cursor < ov.end {
                out.push((cursor..ov.end, overlay_style));
                cursor = ov.end;
            }
            out.push((r, st));
            continue;
        }
        if r.start < ov.start {
            out.push((r.start..ov.start, st));
        }
        let seg_s = r.start.max(ov.start);
        let seg_e = r.end.min(ov.end);
        if cursor < seg_s {
            out.push((cursor..seg_s, overlay_style));
        }
        let mut merged = st;
        if overlay_style.background_color.is_some() {
            merged.background_color = overlay_style.background_color;
        }
        if overlay_style.color.is_some() {
            merged.color = overlay_style.color;
        }
        out.push((seg_s..seg_e, merged));
        cursor = seg_e;
        if r.end > ov.end {
            out.push((ov.end..r.end, st));
        }
    }
    if cursor < ov.end {
        out.push((cursor..ov.end, overlay_style));
    }
    *runs = out;
}

/// Renders rich inline Markdown with mouse-drag text selection, clickable `[[wikilinks]]` and
/// external `[label](url)` links, plus 5-color highlight washes and active in-doc search highlights.
#[allow(clippy::too_many_arguments)]
pub fn render_inline_text(
    id: impl Into<ElementId>,
    raw: &str,
    highlights: &[&Highlight],
    text_size: Pixels,
    line_height: Pixels,
    text_color: Hsla,
    rctx: &ReaderTextCtx,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> Div {
    let elem_id: ElementId = id.into();
    let block_key = format!("{elem_id:?}");
    let (visible, mut runs, links) = parse_inline_markdown_with_links(raw, highlights, pal);

    // Highlight active in-document `⌘F` matches in warm brass wash without overlapping runs
    if !rctx.find_query_lower.is_empty() {
        let find_style = HighlightStyle {
            background_color: Some(pal.accent_selection),
            color: Some(pal.text_1),
            ..Default::default()
        };
        for r in find_case_insensitive_byte_ranges(&visible, &rctx.find_query_lower) {
            overlay_highlight_range(&mut runs, r, find_style);
        }
    }

    let active_sel = rctx.selection_for(&block_key);
    let allow_hl_bar = rctx.allow_highlight_toolbar && !block_key.contains("rag");

    div()
        .w_full()
        .min_w_0()
        .text_size(text_size)
        .line_height(line_height)
        .text_color(text_color)
        .child(SelectableRichText::new(
            elem_id,
            block_key,
            SharedString::from(visible),
            runs,
            links,
            active_sel,
            pal.accent_selection,
            allow_hl_bar,
            cx.entity().clone(),
        ))
}

/// Checks if a highlight matches a paragraph (raw OR stripped inline visible text).
pub fn highlight_matches_paragraph(hl: &Highlight, raw_paragraph: &str, visible_paragraph: &str) -> bool {
    if hl.quote.is_empty() {
        return false;
    }
    if raw_paragraph.contains(&hl.quote) || visible_paragraph.contains(&hl.quote) {
        return true;
    }
    let plain_q = strip_inline_markdown_plain(&hl.quote);
    !plain_q.is_empty() && visible_paragraph.contains(&plain_q)
}

/// Anchored block-level highlight matching: prefers exact `reanchor(full_body)` line bounds
/// so repeated phrases only highlight and attach a margin note to the anchored block.
pub fn highlight_matches_block(
    hl: &Highlight,
    full_body: &str,
    block_start_line: u32,
    block_end_line: u32,
    raw_block: &str,
    visible_block: &str,
) -> bool {
    if hl.quote.is_empty() {
        return false;
    }
    if let Some((start_b, end_b)) = hl.reanchor(full_body) {
        let start_b = start_b.min(full_body.len());
        let end_b = end_b.min(full_body.len()).max(start_b);
        let hl_start_line = (full_body[..start_b].bytes().filter(|&b| b == b'\n').count() + 1) as u32;
        let hl_end_line = (full_body[..end_b].bytes().filter(|&b| b == b'\n').count() + 1) as u32;
        return hl_start_line <= block_end_line && hl_end_line >= block_start_line;
    }
    highlight_matches_paragraph(hl, raw_block, visible_block)
}

/// Returns true if a leading `# H1` heading duplicates the frontmatter document title.
pub fn should_skip_leading_h1(fm_title: &str, h1_text: &str) -> bool {
    let a = fm_title.trim().to_lowercase();
    let b = h1_text.trim().to_lowercase();
    !b.is_empty() && (a == b || a.starts_with(&b) || b.starts_with(&a))
}

/// Strips a leading step prefix like `"1. "` or `"2、"` when Runbook `##` auto-numbering is shown.
pub fn strip_leading_step_number(text: &str) -> &str {
    let trimmed = text.trim();
    let digits_len = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return trimmed;
    }
    let after = &trimmed[digits_len..];
    if let Some(rest) = after.strip_prefix(". ") {
        rest.trim_start()
    } else if let Some(rest) = after.strip_prefix('、') {
        rest.trim_start()
    } else if let Some(rest) = after.strip_prefix(") ") {
        rest.trim_start()
    } else {
        trimmed
    }
}

/// Renders Runbook code with `{{var:default}}` placeholders substituted live from `overrides`,
/// styled in warm brass with an underline so users immediately see the exact command to send.
pub fn render_code_with_brass_overrides(
    code: &str,
    overrides: &BTreeMap<String, String>,
    pal: &AtelierPalette,
) -> Div {
    let mut lines_col = v_flex()
        .w_full()
        .min_w_0()
        .font_family(mono_font_family())
        .text_size(px(13.0))
        .line_height(px(22.0))
        .text_color(pal.text_1);

    for line in code.lines() {
        let mut rendered = String::with_capacity(line.len());
        let mut runs: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
        let mut rest = line;
        while let Some(s) = rest.find("{{") {
            let after = &rest[s + 2..];
            if let Some(e) = after.find("}}") {
                if s > 0 {
                    rendered.push_str(&rest[..s]);
                }
                let token = &after[..e];
                let (key, default_val) = token
                    .split_once(':')
                    .map(|(k, v)| (k.trim(), v.trim()))
                    .unwrap_or((token.trim(), ""));
                let shown = overrides
                    .get(key)
                    .map(String::as_str)
                    .filter(|v| !v.is_empty())
                    .or_else(|| (!default_val.is_empty()).then_some(default_val))
                    .unwrap_or(key);
                let start = rendered.len();
                rendered.push_str(shown);
                let end = rendered.len();
                if end > start {
                    runs.push((
                        start..end,
                        HighlightStyle {
                            color: Some(pal.accent_ink),
                            underline: Some(UnderlineStyle {
                                thickness: px(1.0),
                                color: Some(pal.accent_ink),
                                wavy: false,
                            }),
                            ..Default::default()
                        },
                    ));
                }
                rest = &after[e + 2..];
            } else {
                break;
            }
        }
        rendered.push_str(rest);
        if runs.is_empty() {
            lines_col = lines_col.child(div().min_w_0().child(rendered));
        } else {
            lines_col = lines_col.child(
                div()
                    .min_w_0()
                    .child(StyledText::new(rendered).with_highlights(runs)),
            );
        }
    }
    lines_col
}

/// Renders a quiet v3 Markdown table with clickable inline links inside cells and horizontal scroll for wide tables.
pub fn render_md_table(
    tbl_idx: usize,
    headers: &[String],
    rows: &[Vec<String>],
    rctx: &ReaderTextCtx,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let col_count = headers.len().max(1);
    let min_table_w = if col_count >= 4 {
        px((col_count as f32) * 124.0)
    } else {
        px(240.0)
    };
    let mut tbl = v_flex()
        .w_full()
        .min_w(min_table_w)
        .rounded(dim::RAD_ROW)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line)
        .overflow_hidden();

    let mut hdr = h_flex()
        .flex_none()
        .w_full()
        .min_h(dim::ROW_H)
        .px(px(12.0))
        .py(px(6.0))
        .gap(px(12.0))
        .items_center()
        .bg(pal.bg_0)
        .font_weight(FontWeight::MEDIUM);
    for (hi, h) in headers.iter().enumerate() {
        let h_el = render_inline_text(
            SharedString::from(format!("kn-tbl-h-{tbl_idx}-{hi}")),
            h,
            &[],
            px(12.0),
            px(16.0),
            pal.text_3,
            rctx,
            pal,
            cx,
        );
        hdr = hdr.child(div().flex_1().min_w(px(72.0)).child(h_el));
    }
    tbl = tbl.child(hdr);

    for (ri, row) in rows.iter().enumerate() {
        let mut r_el = h_flex()
            .flex_none()
            .w_full()
            .min_h(dim::ROW_H)
            .px(px(12.0))
            .py(px(6.0))
            .gap(px(12.0))
            .items_start()
            .border_t_1()
            .border_color(pal.line_row);
        for ci in 0..col_count {
            let cell_txt = row.get(ci).map(String::as_str).unwrap_or("");
            let cell_el = render_inline_text(
                SharedString::from(format!("kn-tbl-{tbl_idx}-{ri}-{ci}")),
                cell_txt,
                &[],
                px(13.0),
                px(20.0),
                pal.text_1,
                rctx,
                pal,
                cx,
            );
            r_el = r_el.child(div().flex_1().min_w(px(72.0)).child(cell_el));
        }
        tbl = tbl.child(r_el);
    }

    div()
        .id(("kn-tbl-scroll", tbl_idx))
        .w_full()
        .overflow_x_scroll()
        .child(tbl)
        .into_any_element()
}

/// Renders a standard fenced Markdown code block with language header and one-click Copy button.
#[allow(clippy::too_many_arguments)]
pub fn render_code_block(
    id_prefix: &'static str,
    cid: usize,
    lang: String,
    code: String,
    recently_copied: bool,
    rctx: &ReaderTextCtx,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let copy_key = format!("{id_prefix}-{cid}");
    let code_copy = code.clone();
    let lang_label = if lang.is_empty() {
        "代码".to_string()
    } else {
        lang
    };
    let hover_bg = pal.raise;
    let copy_btn = h_flex()
        .id(SharedString::from(format!("{id_prefix}-cp-{cid}")))
        .flex_none()
        .h(px(24.0))
        .px(px(8.0))
        .gap(px(4.0))
        .items_center()
        .rounded(dim::RAD_BTN)
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(if recently_copied { pal.live } else { pal.text_3 })
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .on_click(cx.listener(move |this, _, _, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(code_copy.clone()));
            this.knowledge.set_copied_hint(copy_key.clone());
            this.knowledge.status_msg = "已复制代码块".into();
            cx.notify();
        }))
        .child(icon_12(
            if recently_copied { Icon::Check } else { Icon::Copy },
            if recently_copied { pal.live } else { pal.text_3 },
        ))
        .child(if recently_copied { "已复制" } else { "复制" });

    v_flex()
        .w_full()
        .rounded(dim::RAD_ROW)
        .bg(pal.bg_0)
        .border_1()
        .border_color(pal.line)
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .h(px(32.0))
                .pl(px(12.0))
                .pr(px(6.0))
                .items_center()
                .border_b_1()
                .border_color(pal.line)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font_family())
                        .text_size(px(12.0))
                        .line_height(px(16.0))
                        .text_color(pal.text_3)
                        .child(lang_label),
                )
                .child(copy_btn),
        )
        .child({
            let code_id = SharedString::from(format!("{id_prefix}-body-{cid}"));
            let block_key = format!("code-{id_prefix}-{cid}");
            let active_sel = rctx.selection_for(&block_key);
            div()
                .id(code_id.clone())
                .w_full()
                .p(px(12.0))
                .overflow_x_scrollbar()
                .font_family(mono_font_family())
                .text_size(px(13.0))
                .line_height(px(22.0))
                .text_color(pal.text_1)
                .child(SelectableRichText::new(
                    ElementId::Name(SharedString::from(format!("{id_prefix}-codesel-{cid}"))),
                    block_key,
                    SharedString::from(code),
                    Vec::new(),
                    Vec::new(),
                    active_sel,
                    pal.accent_selection,
                    false,
                    cx.entity().clone(),
                ))
        })
        .into_any_element()
}

/// Renders an executable `atelier:ssh` / `atelier:db` Runbook card with live parameter preview,
/// one-click Copy, and Pencil-Draft dispatch (`填入终端` / `填入编辑器`, NEVER auto-executing).
#[allow(clippy::too_many_arguments)]
pub fn render_runbook_card(
    doc_id: &str,
    idx_btn: usize,
    target_app: String,
    title: String,
    code: String,
    confirm_required: bool,
    params: BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
    target_hint: Option<String>,
    recently_copied: bool,
    id_prefix: &'static str,
    pal: &AtelierPalette,
    cx: &mut Context<AtelierApp>,
) -> AnyElement {
    let is_ssh = target_app == "ssh";
    let title_cl = title.clone();
    let snippet_for_render = ExecutableSnippet {
        id: format!("{id_prefix}_{idx_btn}"),
        doc_id: doc_id.to_owned(),
        title: title.clone(),
        lang: if is_ssh { "bash".into() } else { "sql".into() },
        target_app,
        code: code.clone(),
        params,
        confirm_required,
        start_line: 1,
    };

    let snippet_for_copy = snippet_for_render.clone();
    let copy_key = format!("{id_prefix}-rb-{idx_btn}");
    let hover_bg = pal.raise;
    let copy_btn = h_flex()
        .id(SharedString::from(format!("{id_prefix}-rb-cp-{idx_btn}")))
        .flex_none()
        .h(px(28.0))
        .px(px(8.0))
        .gap(px(4.0))
        .items_center()
        .rounded(dim::RAD_BTN)
        .text_size(px(12.0))
        .line_height(px(16.0))
        .text_color(if recently_copied { pal.live } else { pal.text_3 })
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .on_click(cx.listener(move |this, _, _, cx| {
            let ov = this.knowledge.effective_runbook_overrides(cx);
            let rendered = snippet_for_copy.render_command(&ov);
            cx.write_to_clipboard(ClipboardItem::new_string(rendered));
            this.knowledge.set_copied_hint(copy_key.clone());
            this.knowledge.status_msg = "已复制命令".into();
            cx.notify();
        }))
        .child(icon_14(
            if recently_copied { Icon::Check } else { Icon::Copy },
            if recently_copied { pal.live } else { pal.text_3 },
        ))
        .when(recently_copied, |el| el.child("已复制"));

    let action_btn = if is_ssh {
        v3_btn(
            SharedString::from(format!("{id_prefix}-ssh-{idx_btn}")),
            "填入终端",
            Some(Icon::PencilLine),
            BtnKind::Secondary,
            false,
            pal,
        )
        .on_click(cx.listener(move |this, _, window, cx| {
            let ov = this.knowledge.effective_runbook_overrides(cx);
            let rendered = snippet_for_render.render_command(&ov);
            let force_confirm = snippet_for_render.confirm_required;
            this.dispatch_runbook_to_ssh_with_confirm(
                &rendered,
                &title_cl,
                force_confirm,
                window,
                cx,
            );
        }))
    } else {
        v3_btn(
            SharedString::from(format!("{id_prefix}-db-{idx_btn}")),
            "填入编辑器",
            Some(Icon::PencilLine),
            BtnKind::Secondary,
            false,
            pal,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            let ov = this.knowledge.effective_runbook_overrides(cx);
            let rendered = snippet_for_render.render_command(&ov);
            this.dispatch_runbook_to_db(&rendered, &title_cl, cx);
        }))
    };

    v_flex()
        .w_full()
        .rounded(dim::RAD_CARD)
        .bg(pal.bg_2)
        .border_1()
        .border_color(pal.line)
        .overflow_hidden()
        .child(
            h_flex()
                .flex_none()
                .h(px(40.0))
                .pl(px(12.0))
                .pr(px(6.0))
                .gap(px(8.0))
                .items_center()
                .child(icon_16(
                    if is_ssh {
                        Icon::Terminal
                    } else {
                        Icon::Database
                    },
                    pal.text_3,
                ))
                .child(
                    div()
                        .flex_none()
                        .whitespace_nowrap()
                        .text_size(px(13.0))
                        .line_height(px(20.0))
                        .text_color(pal.text_2)
                        .child(if is_ssh { "终端" } else { "数据库" }),
                )
                .when_some(target_hint, |el, hint| {
                    el.child(
                        div()
                            .flex_none()
                            .max_w(px(120.0))
                            .truncate()
                            .font_family(mono_font_family())
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.text_3)
                            .child(hint),
                    )
                })
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(13.0))
                        .line_height(px(20.0))
                        .text_color(pal.text_3)
                        .child(title),
                )
                .when(confirm_required, |el| {
                    el.child(
                        div()
                            .flex_none()
                            .whitespace_nowrap()
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .text_color(pal.danger)
                            .child("需确认"),
                    )
                })
                .child(copy_btn)
                .child(action_btn),
        )
        .child(
            div()
                .id(SharedString::from(format!("{id_prefix}-code-{idx_btn}")))
                .mx(px(4.0))
                .mb(px(4.0))
                .p(px(12.0))
                .rounded(dim::RAD_ROW)
                .bg(pal.bg_0)
                .overflow_x_scrollbar()
                .child(render_code_with_brass_overrides(&code, overrides, pal)),
        )
        .into_any_element()
}

/// Renders a local image inside `space_root`, or a safe placeholder for remote/invalid paths.
pub fn render_image_block(
    space_root: &Path,
    doc_rel_path: Option<&str>,
    alt: &str,
    src: &str,
    pal: &AtelierPalette,
) -> AnyElement {
    if let Some(abs_path) = resolve_safe_local_image(space_root, doc_rel_path, src) {
        let caption = if alt.is_empty() {
            src.to_string()
        } else {
            alt.to_string()
        };
        v_flex()
            .w_full()
            .gap(px(6.0))
            .child(
                div()
                    .w_full()
                    .overflow_hidden()
                    .rounded(dim::RAD_ROW)
                    .bg(pal.bg_0)
                    .border_1()
                    .border_color(pal.line)
                    .child(
                        img(abs_path)
                            .w_full()
                            .max_h(px(420.0))
                            .object_fit(ObjectFit::Contain)
                            .rounded(dim::RAD_ROW),
                    ),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .line_height(px(16.0))
                    .text_color(pal.text_3)
                    .child(caption),
            )
            .into_any_element()
    } else {
        let lower = src.trim().to_ascii_lowercase();
        let is_remote = lower.starts_with("http://") || lower.starts_with("https://");
        let hint = if is_remote {
            "外链图片（安全模式仅显示图注，不自动发起网络请求）"
        } else {
            "图片不在当前空间目录内或格式不支持"
        };
        let label = if alt.is_empty() {
            src.to_string()
        } else {
            format!("{alt} · {src}")
        };
        h_flex()
            .w_full()
            .px(px(12.0))
            .py(px(10.0))
            .gap(px(8.0))
            .items_center()
            .rounded(dim::RAD_ROW)
            .bg(pal.bg_2)
            .border_1()
            .border_color(pal.line)
            .child(icon_14(
                if is_remote {
                    Icon::ExternalLink
                } else {
                    Icon::EyeOff
                },
                pal.text_3,
            ))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap(px(2.0))
                    .child(
                        div()
                            .text_size(px(13.0))
                            .text_color(pal.text_2)
                            .truncate()
                            .child(label),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(pal.text_3)
                            .child(hint),
                    ),
            )
            .into_any_element()
    }
}

/// Toggles a Markdown task list checkbox at 0-based `line_idx` (`- [ ]` <-> `- [x]`).
pub fn toggle_markdown_task_at_line(body: &str, line_idx: usize) -> Option<String> {
    let trailing_nl = body.ends_with('\n');
    let mut lines: Vec<String> = body.lines().map(String::from).collect();
    let line = lines.get_mut(line_idx)?;
    let indent_len = line.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
    let indent = line[..indent_len].to_owned();
    let rest = &line[indent_len..];

    let updated = if let Some(after) = rest.strip_prefix("- [ ] ") {
        format!("{indent}- [x] {after}")
    } else if let Some(after) = rest
        .strip_prefix("- [x] ")
        .or_else(|| rest.strip_prefix("- [X] "))
    {
        format!("{indent}- [ ] {after}")
    } else if let Some(after) = rest.strip_prefix("* [ ] ") {
        format!("{indent}* [x] {after}")
    } else {
        let after = rest
            .strip_prefix("* [x] ")
            .or_else(|| rest.strip_prefix("* [X] "))?;
        format!("{indent}* [ ] {after}")
    };
    *line = updated;
    let mut out = lines.join("\n");
    if trailing_nl {
        out.push('\n');
    }
    Some(out)
}

/// Splits a Markdown table row `| a | b |` into trimmed cell strings.
fn split_md_table_row(line: &str) -> Vec<String> {
    let s = line.trim().trim_start_matches('|').trim_end_matches('|');
    s.split('|').map(|c| c.trim().to_owned()).collect()
}

/// Returns true if a line is a Markdown table separator like `| --- | :---: |`.
fn is_md_table_sep(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.contains('|') || !trimmed.contains('-') {
        return false;
    }
    let cells = split_md_table_row(trimmed);
    !cells.is_empty()
        && cells
            .iter()
            .all(|c| !c.is_empty() && c.bytes().all(|b| matches!(b, b'-' | b':' | b' ')))
}

/// Parses an ordered list prefix like `1. foo` or `12. bar` -> `Some(("1", "foo"))`.
fn parse_ordered_list_item(trimmed: &str) -> Option<(String, String)> {
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 4 {
        return None;
    }
    let rest = trimmed[digits..].strip_prefix(". ")?;
    Some((trimmed[..digits].to_owned(), rest.to_owned()))
}

fn leading_indent_depth(line: &str) -> u8 {
    let mut cols = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 2,
            _ => break,
        }
    }
    ((cols / 2).min(4)) as u8
}

/// Backward-compatible Markdown block parser returning `Vec<MdBlock>`.
pub fn parse_markdown_blocks(body: &str) -> Vec<MdBlock> {
    parse_markdown_blocks_with_lines(body)
        .into_iter()
        .map(|lb| lb.block)
        .collect()
}

/// Parses Markdown body into structured blocks with 1-based `start_line`:
/// - Flushes unclosed fenced code blocks at EOF (prevents vanishing text while typing)
/// - Merges consecutive `> ` blockquote lines into one block
/// - Preserves nested list indentation (`depth`) and task source line index (`line_idx`)
pub fn parse_markdown_blocks_with_lines(body: &str) -> Vec<LocatedMdBlock> {
    let mut blocks = Vec::new();
    let mut in_fence = false;
    let mut fence_marker: &'static str = "```";
    let mut fence_start_line: u32 = 1;
    let mut fence_info = String::new();
    let mut fence_buf = Vec::<String>::new();
    let mut para_buf = Vec::<String>::new();
    let mut para_start_line: u32 = 1;
    let mut quote_buf = Vec::<String>::new();
    let mut quote_start_line: u32 = 1;

    let flush_para = |buf: &mut Vec<String>, start_ln: u32, out: &mut Vec<LocatedMdBlock>| {
        if !buf.is_empty() {
            out.push(LocatedMdBlock {
                start_line: start_ln,
                block: MdBlock::Paragraph(buf.join("\n")),
            });
            buf.clear();
        }
    };
    let flush_quote = |buf: &mut Vec<String>, start_ln: u32, out: &mut Vec<LocatedMdBlock>| {
        if !buf.is_empty() {
            out.push(LocatedMdBlock {
                start_line: start_ln,
                block: MdBlock::Quote(buf.join("\n")),
            });
            buf.clear();
        }
    };

    let lines: Vec<&str> = body.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();

        let open_fence = if !in_fence {
            trimmed
                .strip_prefix("```")
                .map(|rest| ("```", rest))
                .or_else(|| trimmed.strip_prefix("~~~").map(|rest| ("~~~", rest)))
        } else {
            None
        };
        if let Some((marker, rest)) = open_fence {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            flush_quote(&mut quote_buf, quote_start_line, &mut blocks);
            in_fence = true;
            fence_marker = marker;
            fence_start_line = line_no;
            fence_info = rest.trim().to_owned();
            fence_buf.clear();
            idx += 1;
            continue;
        }
        if in_fence && trimmed.starts_with(fence_marker) {
            let code = fence_buf.join("\n");
            let blk = parse_runbook_fence(&fence_info, &code).unwrap_or_else(|| MdBlock::Code {
                lang: fence_info
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_owned(),
                code,
            });
            blocks.push(LocatedMdBlock {
                start_line: fence_start_line,
                block: blk,
            });
            in_fence = false;
            fence_info.clear();
            fence_buf.clear();
            idx += 1;
            continue;
        }
        if in_fence {
            fence_buf.push(line.to_owned());
            idx += 1;
            continue;
        }
        if trimmed.is_empty() {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            flush_quote(&mut quote_buf, quote_start_line, &mut blocks);
            idx += 1;
            continue;
        }

        // Consecutive blockquote lines merge into one Quote block
        if let Some(rest) = trimmed.strip_prefix("> ").or_else(|| (trimmed == ">").then_some("")) {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            if quote_buf.is_empty() {
                quote_start_line = line_no;
            }
            quote_buf.push(rest.to_owned());
            idx += 1;
            continue;
        }
        flush_quote(&mut quote_buf, quote_start_line, &mut blocks);

        // Horizontal rule: --- / *** / ___
        if trimmed.len() >= 3
            && (trimmed.bytes().all(|b| b == b'-' || b == b' ')
                && trimmed.bytes().filter(|&b| b == b'-').count() >= 3
                || trimmed.bytes().all(|b| b == b'*' || b == b' ')
                    && trimmed.bytes().filter(|&b| b == b'*').count() >= 3
                || trimmed.bytes().all(|b| b == b'_' || b == b' ')
                    && trimmed.bytes().filter(|&b| b == b'_').count() >= 3)
        {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::HorizontalRule,
            });
            idx += 1;
            continue;
        }

        // Markdown table
        if trimmed.contains('|') && idx + 1 < lines.len() && is_md_table_sep(lines[idx + 1]) {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            let headers = split_md_table_row(trimmed);
            idx += 2;
            let mut rows = Vec::new();
            while idx < lines.len() {
                let r_trim = lines[idx].trim();
                if r_trim.is_empty() || !r_trim.contains('|') {
                    break;
                }
                rows.push(split_md_table_row(r_trim));
                idx += 1;
            }
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::Table { headers, rows },
            });
            continue;
        }

        let depth = leading_indent_depth(line);
        if let Some(rest) = trimmed.strip_prefix("#### ") {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::Heading {
                    level: 4,
                    text: rest.to_owned(),
                },
            });
        } else if let Some(rest) = trimmed.strip_prefix("### ") {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::Heading {
                    level: 3,
                    text: rest.to_owned(),
                },
            });
        } else if let Some(rest) = trimmed.strip_prefix("## ") {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::Heading {
                    level: 2,
                    text: rest.to_owned(),
                },
            });
        } else if let Some(rest) = trimmed.strip_prefix("# ") {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::Heading {
                    level: 1,
                    text: rest.to_owned(),
                },
            });
        } else if let Some((alt, src)) = parse_markdown_image_line(trimmed) {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::Image { alt, src },
            });
        } else if let Some(rest) = trimmed
            .strip_prefix("- [x] ")
            .or_else(|| trimmed.strip_prefix("- [X] "))
            .or_else(|| trimmed.strip_prefix("* [x] "))
            .or_else(|| trimmed.strip_prefix("* [X] "))
        {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::TaskItem {
                    depth,
                    checked: true,
                    text: rest.to_owned(),
                    line_idx: idx,
                },
            });
        } else if let Some(rest) = trimmed
            .strip_prefix("- [ ] ")
            .or_else(|| trimmed.strip_prefix("* [ ] "))
        {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::TaskItem {
                    depth,
                    checked: false,
                    text: rest.to_owned(),
                    line_idx: idx,
                },
            });
        } else if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::ListItem {
                    depth,
                    text: rest.to_owned(),
                },
            });
        } else if let Some((num, text)) = parse_ordered_list_item(trimmed) {
            flush_para(&mut para_buf, para_start_line, &mut blocks);
            blocks.push(LocatedMdBlock {
                start_line: line_no,
                block: MdBlock::OrderedListItem { depth, num, text },
            });
        } else {
            if para_buf.is_empty() {
                para_start_line = line_no;
            }
            para_buf.push(line.to_owned());
        }
        idx += 1;
    }

    flush_para(&mut para_buf, para_start_line, &mut blocks);
    flush_quote(&mut quote_buf, quote_start_line, &mut blocks);
    // Flush an unclosed fenced code block at EOF so live editing never makes code vanish
    if in_fence {
        let code = fence_buf.join("\n");
        let blk = parse_runbook_fence(&fence_info, &code).unwrap_or_else(|| MdBlock::Code {
            lang: fence_info
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_owned(),
            code,
        });
        blocks.push(LocatedMdBlock {
            start_line: fence_start_line,
            block: blk,
        });
    }
    blocks
}

fn parse_markdown_image_line(trimmed: &str) -> Option<(String, String)> {
    let rest = trimmed.strip_prefix("![")?;
    let rest = rest.strip_suffix(')')?;
    let sep = rest.find("](")?;
    let alt = rest[..sep].trim().to_owned();
    let mut src_part = rest[sep + 2..].trim();
    if src_part.is_empty() {
        return None;
    }
    if let Some(stripped) = src_part.strip_prefix('<') {
        let end_gt = stripped.find('>')?;
        src_part = stripped[..end_gt].trim();
    } else if let Some((path_only, _title)) = src_part.split_once(char::is_whitespace) {
        src_part = path_only.trim();
    }
    if src_part.is_empty() {
        return None;
    }
    Some((alt, src_part.to_owned()))
}

/// Strictly validates and resolves a local Markdown image path within `space_root`.
/// - Rejects remote URLs, absolute paths, drive letters, unsupported extensions, and symlinks
///   or `..` sequences that escape `space_root` (enforced via `canonicalize` + `starts_with`).
/// - Safely allows document-relative paths such as `assets/2026-12/a.png`, `../assets/a.png`,
///   and `../../assets/2026-12/a.png` as long as the canonical file resides strictly inside `space_root`.
pub fn resolve_safe_local_image(
    space_root: &Path,
    doc_rel_path: Option<&str>,
    src: &str,
) -> Option<PathBuf> {
    let trimmed = src.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("://")
        || lower.starts_with("data:")
        || lower.starts_with("file:")
        || lower.starts_with("http:")
        || lower.starts_with("https:")
        || trimmed.starts_with("//")
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
    {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }

    let normalized = trimmed.replace('\\', "/");
    let rel_path = Path::new(&normalized);
    if rel_path.is_absolute() {
        return None;
    }

    let ext = rel_path
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif") {
        return None;
    }

    let canon_root = std::fs::canonicalize(space_root).ok()?;
    let mut candidates = Vec::new();

    // 1. Direct space-relative candidate (only when free of `..`)
    if !rel_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)))
    {
        candidates.push(space_root.join(rel_path));
    }

    // 2. Document-relative candidate (handles `../assets/...` and `../../assets/...` safely)
    if let Some(doc_rel) = doc_rel_path
        && let Some(parent) = Path::new(doc_rel).parent()
        && !parent.as_os_str().is_empty()
    {
        candidates.push(space_root.join(parent).join(rel_path));
    }

    // 3. Legacy clipped image compatibility (`../assets/YYYY-MM/<hash>.<ext>` inside `clips/YYYY-MM/`)
    if let Some(rest) = normalized.strip_prefix("../assets/")
        && !rest.contains("..")
    {
        candidates.push(space_root.join("assets").join(rest));
    }

    for cand in candidates {
        if let Ok(canon) = std::fs::canonicalize(&cand)
            && canon.starts_with(&canon_root)
            && canon.is_file()
        {
            return Some(canon);
        }
    }
    None
}

fn parse_runbook_fence(info: &str, code: &str) -> Option<MdBlock> {
    let target_app = if info.contains("atelier:ssh") {
        "ssh"
    } else if info.contains("atelier:db") {
        "db"
    } else {
        return None;
    };
    let title = extract_fence_attr(info, "name").unwrap_or_else(|| {
        if target_app == "ssh" {
            "SSH Runbook".into()
        } else {
            "DB Runbook".into()
        }
    });
    let confirm_required = info.contains("confirm=true");
    let mut params = BTreeMap::new();
    let mut rest = code;
    while let Some(s) = rest.find("{{") {
        let after = &rest[s + 2..];
        if let Some(e) = after.find("}}") {
            let token = &after[..e];
            let (k, v) = token
                .split_once(':')
                .map(|(k, v)| (k.trim(), v.trim()))
                .unwrap_or((token.trim(), ""));
            if !k.is_empty() {
                params.insert(k.to_owned(), v.to_owned());
            }
            rest = &after[e + 2..];
        } else {
            break;
        }
    }
    Some(MdBlock::RunbookBlock {
        target_app: target_app.to_owned(),
        title,
        code: code.to_owned(),
        confirm_required,
        params,
    })
}

fn extract_fence_attr(info: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = info.find(&needle)? + needle.len();
    let end = info[start..].find('"')?;
    Some(info[start..start + end].to_owned())
}
