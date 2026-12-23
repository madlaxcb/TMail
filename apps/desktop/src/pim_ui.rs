//! Shared PIM workspace primitives (`ui_design_plan_v1.1.md` §5.8): toolbar, buttons,
//! segmented controls, labeled fields, section cards, navigation rows, empty states.
//! Zero raw hex colors and zero hardcoded numeric corner radii (all from `TmailPalette`).

use crate::icons::lucide_icon;
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Div, ElementId, FontWeight, Hsla, InteractiveElement, IntoElement, ParentElement,
    ScrollHandle, SharedString, Stateful, StatefulInteractiveElement, Styled, div,
    prelude::FluentBuilder as _,
};
use gpui_component::scroll::Scrollbar;
use mail_core::presentation::BadgeTone;

pub const TOOLBAR_H: f32 = 52.0;
pub const INSPECTOR_W: f32 = 340.0;
pub const NAV_W: f32 = 216.0;

/// Returns `color` with a replaced alpha channel (token-derived tints).
pub fn tint(color: Hsla, alpha: f32) -> Hsla {
    Hsla { a: alpha, ..color }
}

/// 52 px module toolbar (`surface.list` + bottom hairline).
pub fn toolbar(p: &TmailPalette) -> Div {
    div()
        .w_full()
        .h(p.sp(TOOLBAR_H))
        .flex_shrink_0()
        .px(p.sp(16.0))
        .bg(p.list)
        .border_b_1()
        .border_color(p.border_subtle)
        .flex()
        .items_center()
        .justify_between()
        .gap(p.sp(10.0))
}

/// Module icon + `type.title` heading.
pub fn toolbar_title(p: &TmailPalette, icon: &'static str, title: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .items_center()
        .gap(p.sp(8.0))
        .flex_shrink_0()
        .child(lucide_icon(icon, p.sp(18.0), p.accent))
        .child(
            div()
                .text_size(p.sp(15.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_primary)
                .child(title.into()),
        )
}

/// Small count chip (`accent.subtle` background).
pub fn count_chip(p: &TmailPalette, count: usize, warn: bool) -> Div {
    let (bg, fg) = if warn {
        let (b, f, _) = p.badge_colors(BadgeTone::Warning);
        (b, f)
    } else {
        (p.accent_subtle, p.accent)
    };
    div()
        .px(p.sp(7.0))
        .py(p.sp(1.0))
        .rounded(p.r_pill)
        .bg(bg)
        .text_size(p.sp(10.5))
        .text_color(fg)
        .child(count.to_string())
}

/// Accent-filled primary button (height 30, optional leading icon).
pub fn primary_button(
    p: &TmailPalette,
    id: impl Into<ElementId>,
    icon: Option<&'static str>,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    let hover = p.accent_hover;
    div()
        .id(id)
        .h(p.sp(30.0))
        .px(p.sp(12.0))
        .flex_shrink_0()
        .rounded(p.r_md)
        .bg(p.accent)
        .hover(move |s| s.bg(hover))
        .flex()
        .items_center()
        .justify_center()
        .gap(p.sp(6.0))
        .text_size(p.sp(12.5))
        .text_color(p.text_on_accent)
        .cursor_pointer()
        .when_some(icon, |d, ic| d.child(lucide_icon(ic, p.sp(14.0), p.text_on_accent)))
        .child(label.into())
}

/// Borderless ghost button (hover `fill.hover`, active `fill.selected`).
pub fn ghost_button(
    p: &TmailPalette,
    id: impl Into<ElementId>,
    icon: Option<&'static str>,
    label: Option<SharedString>,
    active: bool,
) -> Stateful<Div> {
    let hover = p.hover_fill;
    let fg = if active { p.accent } else { p.text_secondary };
    let has_label = label.is_some();
    div()
        .id(id)
        .h(p.sp(30.0))
        .when(has_label, |d| d.px(p.sp(10.0)))
        .when(!has_label, |d| d.w(p.sp(30.0)))
        .flex_shrink_0()
        .rounded(p.r_md)
        .when(active, |d| d.bg(p.selected))
        .when(!active, |d| d.hover(move |s| s.bg(hover)))
        .flex()
        .items_center()
        .justify_center()
        .gap(p.sp(6.0))
        .text_size(p.sp(12.5))
        .text_color(if active { p.accent } else { p.text_primary })
        .cursor_pointer()
        .when_some(icon, |d, ic| d.child(lucide_icon(ic, p.sp(15.0), fg)))
        .when_some(label, |d, l| d.child(l))
}

/// Ghost button tinted with `status.danger` (destructive actions).
pub fn danger_button(
    p: &TmailPalette,
    id: impl Into<ElementId>,
    icon: Option<&'static str>,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    let (bg, fg, _) = p.badge_colors(BadgeTone::Danger);
    div()
        .id(id)
        .h(p.sp(30.0))
        .px(p.sp(10.0))
        .flex_shrink_0()
        .rounded(p.r_md)
        .hover(move |s| s.bg(bg))
        .flex()
        .items_center()
        .gap(p.sp(6.0))
        .text_size(p.sp(12.5))
        .text_color(fg)
        .cursor_pointer()
        .when_some(icon, |d, ic| d.child(lucide_icon(ic, p.sp(14.0), fg)))
        .child(label.into())
}

/// Segmented control track (`fill.subtle`).
pub fn segmented_track(p: &TmailPalette) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(p.sp(2.0))
        .p(p.sp(2.0))
        .rounded(p.r_md)
        .bg(p.subtle_fill)
}

/// One segment inside a `segmented_track`.
pub fn segment_item(
    p: &TmailPalette,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    let hover = p.hover_fill;
    div()
        .id(id)
        .h(p.sp(26.0))
        .px(p.sp(10.0))
        .rounded(p.r_sm)
        .flex()
        .items_center()
        .justify_center()
        .text_size(p.sp(12.0))
        .cursor_pointer()
        .when(selected, |d| {
            d.bg(p.raised)
                .border_1()
                .border_color(p.border_subtle)
                .text_color(p.text_primary)
                .font_weight(FontWeight::MEDIUM)
        })
        .when(!selected, |d| d.text_color(p.text_secondary).hover(move |s| s.bg(hover)))
        .child(label.into())
}

/// Caption-style group label (`type.caption`).
pub fn caption(p: &TmailPalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(p.sp(11.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(p.text_tertiary)
        .child(text.into())
}

/// Labeled form field: label above, control below.
pub fn field(p: &TmailPalette, label: impl Into<SharedString>, control: impl IntoElement) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(p.sp(4.0))
        .child(
            div()
                .text_size(p.sp(11.5))
                .text_color(p.text_secondary)
                .child(label.into()),
        )
        .child(control)
}

/// 32 px soft input container with optional leading icon.
pub fn input_box(
    p: &TmailPalette,
    id: impl Into<ElementId>,
    icon: Option<&'static str>,
    input: AnyElement,
) -> Stateful<Div> {
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .min_h(p.sp(32.0))
        .px(p.sp(10.0))
        .rounded(p.r_md)
        .bg(p.subtle_fill)
        .border_1()
        .border_color(p.border_subtle)
        .flex()
        .items_center()
        .gap(p.sp(8.0))
        .when_some(icon, |d, ic| d.child(lucide_icon(ic, p.sp(14.0), p.text_tertiary)))
        .child(div().flex_1().min_w_0().child(input))
}

/// Grouped form card (`surface.raised`, `radius.lg`) with caption title.
pub fn section_card(p: &TmailPalette, title: impl Into<SharedString>) -> Div {
    div()
        .w_full()
        .p(p.sp(12.0))
        .rounded(p.r_lg)
        .bg(p.raised)
        .border_1()
        .border_color(p.border_subtle)
        .flex()
        .flex_col()
        .gap(p.sp(10.0))
        .child(caption(p, title))
}

/// Toggle switch (accent when on).
pub fn switch(p: &TmailPalette, id: impl Into<ElementId>, on: bool) -> Stateful<Div> {
    div()
        .id(id)
        .w(p.sp(32.0))
        .h(p.sp(18.0))
        .flex_shrink_0()
        .p(p.sp(2.0))
        .rounded(p.r_pill)
        .bg(if on { p.accent } else { p.border_strong })
        .flex()
        .items_center()
        .when(on, |d| d.justify_end())
        .cursor_pointer()
        .child(div().size(p.sp(14.0)).rounded(p.r_pill).bg(p.raised))
}

/// Sidebar navigation row (folder-sidebar spec: 32 px, 3 px accent indicator, count chip).
#[allow(clippy::too_many_arguments)]
pub fn nav_row(
    p: &TmailPalette,
    id: impl Into<ElementId>,
    icon: &'static str,
    icon_color: Hsla,
    label: impl Into<SharedString>,
    count: Option<usize>,
    count_warn: bool,
    active: bool,
) -> Stateful<Div> {
    let hover = p.hover_fill;
    div()
        .id(id)
        .w_full()
        .h(p.sp(32.0))
        .pr(p.sp(8.0))
        .rounded(p.r_md)
        .when(active, |d| d.bg(p.selected))
        .when(!active, |d| d.hover(move |s| s.bg(hover)))
        .flex()
        .items_center()
        .gap(p.sp(8.0))
        .cursor_pointer()
        .child(
            div()
                .w(p.sp(3.0))
                .h(p.sp(16.0))
                .rounded(p.r_pill)
                .when(active, |d| d.bg(p.accent)),
        )
        .child(lucide_icon(icon, p.sp(16.0), if active { p.accent } else { icon_color }))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(p.sp(12.5))
                .text_color(if active { p.accent } else { p.text_primary })
                .child(label.into()),
        )
        .when_some(count.filter(|c| *c > 0), |d, c| d.child(count_chip(p, c, count_warn)))
}

/// Centered empty state with icon medallion, title and body.
pub fn empty_state(
    p: &TmailPalette,
    icon: &'static str,
    title: impl Into<SharedString>,
    body: impl Into<SharedString>,
) -> Div {
    div()
        .w_full()
        .py(p.sp(56.0))
        .flex()
        .flex_col()
        .items_center()
        .gap(p.sp(10.0))
        .child(
            div()
                .size(p.sp(48.0))
                .rounded(p.r_pill)
                .bg(p.accent_subtle)
                .flex()
                .items_center()
                .justify_center()
                .child(lucide_icon(icon, p.sp(24.0), p.accent)),
        )
        .child(
            div()
                .text_size(p.sp(15.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_primary)
                .child(title.into()),
        )
        .child(
            div()
                .max_w(p.sp(360.0))
                .text_size(p.sp(12.5))
                .text_color(p.text_secondary)
                .text_center()
                .child(body.into()),
        )
}

/// Semantic note banner (reuses `badge_colors`).
pub fn note_banner(p: &TmailPalette, tone: BadgeTone, text: impl Into<SharedString>) -> Div {
    let (bg, fg, bdr) = p.badge_colors(tone);
    div()
        .w_full()
        .px(p.sp(10.0))
        .py(p.sp(7.0))
        .rounded(p.r_md)
        .bg(bg)
        .border_1()
        .border_color(bdr)
        .text_size(p.sp(11.5))
        .text_color(fg)
        .child(text.into())
}

/// Right-side inspector frame (340 px, `surface.sidebar`) wrapping a scrollable column.
pub fn inspector(
    p: &TmailPalette,
    id: &'static str,
    scroll_handle: &ScrollHandle,
    content: Div,
) -> Div {
    div()
        .relative()
        .w(p.sp(INSPECTOR_W))
        .flex_shrink_0()
        .h_full()
        .bg(p.sidebar)
        .border_l_1()
        .border_color(p.border_subtle)
        .child(
            div()
                .id(id)
                .size_full()
                .overflow_y_scroll()
                .track_scroll(scroll_handle)
                .p(p.sp(16.0))
                .pr(p.sp(20.0))
                .child(content.flex().flex_col().gap(p.sp(12.0))),
        )
        .child(Scrollbar::vertical(scroll_handle))
}

/// Inspector action bar: primary actions left, destructive pushed right.
pub fn action_bar(p: &TmailPalette) -> Div {
    div().w_full().flex().flex_wrap().items_center().gap(p.sp(6.0))
}

/// Circular avatar: local image when available, else deterministic initials.
pub fn avatar(
    p: &TmailPalette,
    size: f32,
    initials: impl Into<SharedString>,
    bg: Hsla,
    image: Option<std::path::PathBuf>,
) -> AnyElement {
    match image {
        Some(pb) => gpui::img(pb)
            .size(p.sp(size))
            .flex_shrink_0()
            .rounded(p.r_pill)
            .into_any_element(),
        None => div()
            .size(p.sp(size))
            .flex_shrink_0()
            .rounded(p.r_pill)
            .bg(bg)
            .flex()
            .items_center()
            .justify_center()
            .text_size(p.sp(size * 0.36))
            .font_weight(FontWeight::MEDIUM)
            .text_color(p.text_on_accent)
            .child(initials.into())
            .into_any_element(),
    }
}
