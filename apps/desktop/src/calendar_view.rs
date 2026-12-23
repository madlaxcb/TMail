//! Local SQLCipher-encrypted Calendar workspace (`ui_design_plan_v1.1.md` §5.8.2).
//! Unified 1px grid month card, today accent circle, token-tinted event pills,
//! and right-side grouped inspector with direct recurrence segmented control.
//! Zero raw hex colors, zero hardcoded numeric corner radii, strict EN/zh-CN bilingual UI.

use crate::icons::{
    ICON_BELL, ICON_CALENDAR, ICON_CHEVRON_DOWN, ICON_CHEVRON_LEFT, ICON_CHEVRON_RIGHT,
    ICON_CHEVRON_UP, ICON_CLOCK, ICON_DOWNLOAD, ICON_FOLDER_INPUT, ICON_MAIL, ICON_MAP_PIN,
    ICON_PLUS, ICON_REPEAT, ICON_TRASH_2, lucide_icon,
};
use crate::pim_ui;
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Entity, FontWeight, InteractiveElement, IntoElement, ParentElement,
    ScrollHandle, SharedString, StatefulInteractiveElement, Styled, div,
    prelude::FluentBuilder as _,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState};
use mail_core::domain::{CalendarEventRecord, RecurrenceKind, UiLanguage};
use mail_core::presentation::{
    BadgeTone, days_from_civil_ymd, expand_event_occurrences_in_range, format_hm_offset,
    month_grid_days, month_grid_epoch_range, parse_ymd, tr,
};
use std::collections::HashMap;

pub struct CalendarViewParams<'a> {
    pub lang: UiLanguage,
    pub tz_offset_secs: i64,
    pub today_ymd: (i32, u32, u32),
    pub year: i32,
    pub month: u32,
    pub picker_open: bool,
    pub picker_year: i32,
    pub selected_date: &'a str,
    pub events: &'a [CalendarEventRecord],
    pub editing_id: Option<&'a str>,
    pub all_day: bool,
    pub recurrence: RecurrenceKind,
    pub color_index: u8,
    pub source_message_id: Option<&'a str>,
    pub note: Option<&'a (BadgeTone, String)>,
    pub title_input: &'a Entity<InputState>,
    pub date_input: &'a Entity<InputState>,
    pub start_time_input: &'a Entity<InputState>,
    pub end_time_input: &'a Entity<InputState>,
    pub location_input: &'a Entity<InputState>,
    pub desc_input: &'a Entity<InputState>,
    pub reminder_input: &'a Entity<InputState>,
    pub scroll_handle: &'a ScrollHandle,
}

fn month_name_en(month: u32) -> &'static str {
    match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        _ => "December",
    }
}

fn month_short_en(month: u32) -> &'static str {
    match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    }
}

fn weekday_label(lang: UiLanguage, year: i32, month: u32, day: u32) -> &'static str {
    // 1970-01-01 was Thursday (3 with Monday = 0).
    let wd = (days_from_civil_ymd(year, month, day) + 3).rem_euclid(7);
    if lang.is_zh() {
        match wd {
            0 => "星期一",
            1 => "星期二",
            2 => "星期三",
            3 => "星期四",
            4 => "星期五",
            5 => "星期六",
            _ => "星期日",
        }
    } else {
        match wd {
            0 => "Monday",
            1 => "Tuesday",
            2 => "Wednesday",
            3 => "Thursday",
            4 => "Friday",
            5 => "Saturday",
            _ => "Sunday",
        }
    }
}

fn short_recurrence_label(lang: UiLanguage, rec: RecurrenceKind) -> &'static str {
    match rec {
        RecurrenceKind::None => tr(lang, "Off", "无"),
        RecurrenceKind::Daily => tr(lang, "Day", "日"),
        RecurrenceKind::Weekly => tr(lang, "Wk", "周"),
        RecurrenceKind::Monthly => tr(lang, "Mo", "月"),
        RecurrenceKind::Yearly => tr(lang, "Yr", "年"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_calendar_view<V: 'static>(
    params: CalendarViewParams<'_>,
    p: &TmailPalette,
    on_shift_month: impl Fn(&mut V, i32, &mut Context<V>) + 'static + Clone,
    on_jump_today: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_picker: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_shift_picker_year: impl Fn(&mut V, i32, &mut Context<V>) + 'static + Clone,
    on_pick_year_month: impl Fn(&mut V, i32, u32, &mut Context<V>) + 'static + Clone,
    on_select_day: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_new_event: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_edit_event: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_toggle_all_day: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_recurrence: impl Fn(&mut V, RecurrenceKind, &mut Context<V>) + 'static + Clone,
    on_set_color: impl Fn(&mut V, u8, &mut Context<V>) + 'static + Clone,
    on_save_event: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_delete_event: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_import_ics: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_export_ics: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_open_source_msg: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    cx: &mut Context<V>,
) -> AnyElement {
    let lang = params.lang;
    let tz = params.tz_offset_secs;
    let grid = month_grid_days(params.year, params.month);
    let (range_start, range_end) = month_grid_epoch_range(params.year, params.month, tz);

    let mut by_day: HashMap<String, Vec<(&CalendarEventRecord, i64)>> = HashMap::new();
    for ev in params.events {
        let occs = expand_event_occurrences_in_range(ev, range_start, range_end, tz);
        for occ in occs {
            let (sy, sm, sd, _, _, _) =
                mail_core::presentation::epoch_ms_to_ymd_hms_offset(occ.start_ms, tz);
            let key = format!("{sy:04}-{sm:02}-{sd:02}");
            by_day.entry(key).or_default().push((ev, occ.start_ms));
        }
    }
    for items in by_day.values_mut() {
        items.sort_by_key(|(_, ms)| *ms);
    }

    let month_title = if lang.is_zh() {
        format!("{} 年 {:02} 月", params.year, params.month)
    } else {
        format!("{} {}", month_name_en(params.month), params.year)
    };

    // 52 px unified toolbar (§5.8.2)
    let on_prev = on_shift_month.clone();
    let on_next = on_shift_month;
    let toolbar = pim_ui::toolbar(p)
        .child(
            div()
                .flex()
                .items_center()
                .gap(p.sp(6.0))
                .child(
                    div()
                        .id("cal-ym-picker-toggle")
                        .h(p.sp(32.0))
                        .px(p.sp(8.0))
                        .rounded(p.r_md)
                        .when(params.picker_open, |d| d.bg(p.selected))
                        .hover({
                            let hv = p.hover_fill;
                            move |s| s.bg(hv)
                        })
                        .flex()
                        .items_center()
                        .gap(p.sp(6.0))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| on_toggle_picker(this, cx)))
                        .child(lucide_icon(ICON_CALENDAR, p.sp(18.0), p.accent))
                        .child(
                            div()
                                .text_size(p.sp(15.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(if params.picker_open {
                                    p.accent
                                } else {
                                    p.text_primary
                                })
                                .child(month_title),
                        )
                        .child(lucide_icon(
                            if params.picker_open {
                                ICON_CHEVRON_UP
                            } else {
                                ICON_CHEVRON_DOWN
                            },
                            p.sp(14.0),
                            if params.picker_open {
                                p.accent
                            } else {
                                p.text_secondary
                            },
                        )),
                )
                .child(div().w(p.sp(6.0)))
                .child(
                    pim_ui::ghost_button(p, "cal-prev", Some(ICON_CHEVRON_LEFT), None, false)
                        .on_click(cx.listener(move |this, _, _, cx| on_prev(this, -1, cx))),
                )
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cal-today",
                        None,
                        Some(tr(lang, "Today", "今天").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_jump_today(this, cx))),
                )
                .child(
                    pim_ui::ghost_button(p, "cal-next", Some(ICON_CHEVRON_RIGHT), None, false)
                        .on_click(cx.listener(move |this, _, _, cx| on_next(this, 1, cx))),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(p.sp(6.0))
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cal-import",
                        Some(ICON_FOLDER_INPUT),
                        Some(tr(lang, "Import .ics", "导入 .ics").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_import_ics(this, cx))),
                )
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cal-export",
                        Some(ICON_DOWNLOAD),
                        Some(tr(lang, "Export .ics", "导出 .ics").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_export_ics(this, cx))),
                )
                .child(
                    pim_ui::primary_button(
                        p,
                        "cal-new",
                        Some(ICON_PLUS),
                        tr(lang, "New Event", "新建日程"),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_new_event(this, cx))),
                ),
        );

    // Month grid inside a single crisp bordered surface card with 1 px interior hairlines
    let weekdays_en = ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"];
    let weekdays_zh = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"];
    let weekdays = if lang.is_zh() { weekdays_zh } else { weekdays_en };

    let mut header_row = div()
        .w_full()
        .h(p.sp(32.0))
        .flex_shrink_0()
        .bg(p.sidebar)
        .border_b_1()
        .border_color(p.border_subtle)
        .flex()
        .items_center();
    for (idx, wd) in weekdays.into_iter().enumerate() {
        let is_weekend = idx >= 5;
        header_row = header_row.child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .justify_center()
                .text_size(p.sp(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(if is_weekend {
                    p.text_tertiary
                } else {
                    p.text_secondary
                })
                .child(wd),
        );
    }

    let today_str = format!(
        "{:04}-{:02}-{:02}",
        params.today_ymd.0, params.today_ymd.1, params.today_ymd.2
    );
    let hover_bg = p.hover_fill;
    let pill_alpha = if p.is_dark { 0.22 } else { 0.12 };
    let mut rows_col = div().flex_1().min_h_0().w_full().flex().flex_col();
    for r in 0..6usize {
        let mut row_div = div()
            .flex_1()
            .min_h_0()
            .w_full()
            .flex()
            .when(r < 5, |d| d.border_b_1().border_color(p.border_subtle));
        for c in 0..7usize {
            let cell = grid[r * 7 + c];
            let date_key = format!("{:04}-{:02}-{:02}", cell.year, cell.month, cell.day);
            let is_today = date_key == today_str;
            let is_sel = date_key == params.selected_date;
            let is_weekend = c >= 5;
            let day_events = by_day.get(&date_key);
            let sel_key = date_key.clone();
            let on_sel = on_select_day.clone();

            let base_bg = if is_sel {
                p.accent_subtle
            } else if cell.in_current_month {
                p.raised
            } else {
                p.subtle_fill
            };

            let day_badge = div()
                .size(p.sp(26.0))
                .flex_shrink_0()
                .rounded(p.r_pill)
                .when(is_today, |d| d.bg(p.accent))
                .flex()
                .items_center()
                .justify_center()
                .text_size(p.sp(13.5))
                .font_weight(if is_today || is_sel {
                    FontWeight::BOLD
                } else {
                    FontWeight::SEMIBOLD
                })
                .text_color(if is_today {
                    p.text_on_accent
                } else if is_sel {
                    p.accent
                } else if !cell.in_current_month {
                    p.text_tertiary
                } else if is_weekend {
                    p.text_secondary
                } else {
                    p.text_primary
                })
                .child(cell.day.to_string());

            let watermark_color = if is_today || is_sel {
                pim_ui::tint(p.accent, if p.is_dark { 0.18 } else { 0.12 })
            } else if cell.in_current_month {
                pim_ui::tint(p.text_primary, if p.is_dark { 0.08 } else { 0.06 })
            } else {
                pim_ui::tint(p.text_tertiary, if p.is_dark { 0.06 } else { 0.05 })
            };

            let mut cell_div = div()
                .id(SharedString::from(format!("cal-day-{date_key}")))
                .relative()
                .flex_1()
                .min_w_0()
                .h_full()
                .min_h(p.sp(68.0))
                .p(p.sp(6.0))
                .bg(base_bg)
                .when(!is_sel, |d| d.hover(move |s| s.bg(hover_bg)))
                .when(c < 6, |d| d.border_r_1().border_color(p.border_subtle))
                .flex()
                .flex_col()
                .gap(p.sp(3.0))
                .overflow_hidden()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| on_sel(this, sel_key.clone(), cx)))
                .child(
                    div()
                        .absolute()
                        .top(p.sp(0.0))
                        .right(p.sp(0.0))
                        .bottom(p.sp(0.0))
                        .left(p.sp(0.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(p.sp(46.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(watermark_color)
                        .child(cell.day.to_string()),
                )
                .child(day_badge);

            if let Some(items) = day_events {
                for (ev, occ_start) in items.iter().take(3) {
                    let dot = p.account_color(usize::from(ev.color_index));
                    let label = if ev.all_day {
                        ev.title.clone()
                    } else {
                        format!("{} {}", format_hm_offset(*occ_start, tz), ev.title)
                    };
                    cell_div = cell_div.child(
                        div()
                            .w_full()
                            .min_w_0()
                            .h(p.sp(18.0))
                            .rounded(p.r_sm)
                            .bg(pim_ui::tint(dot, pill_alpha))
                            .flex()
                            .items_center()
                            .gap(p.sp(5.0))
                            .overflow_hidden()
                            .pr(p.sp(4.0))
                            .child(div().w(p.sp(3.0)).h_full().flex_shrink_0().bg(dot))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_primary)
                                    .child(label),
                            ),
                    );
                }
                if items.len() > 3 {
                    let more = items.len() - 3;
                    cell_div = cell_div.child(
                        div()
                            .px(p.sp(4.0))
                            .text_size(p.sp(10.0))
                            .text_color(p.text_tertiary)
                            .child(if lang.is_zh() {
                                format!("+{more} 项")
                            } else {
                                format!("+{more} more")
                            }),
                    );
                }
            }
            row_div = row_div.child(cell_div);
        }
        rows_col = rows_col.child(row_div);
    }

    let left_grid = div()
        .flex_1()
        .min_w_0()
        .h_full()
        .p(p.sp(16.0))
        .bg(p.list)
        .flex()
        .flex_col()
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .rounded(p.r_lg)
                .bg(p.raised)
                .border_1()
                .border_color(p.border_subtle)
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(header_row)
                .child(rows_col),
        );

    // Inspector header: prominent date + weekday + count
    let day_items = by_day.get(params.selected_date);
    let day_count = day_items.map_or(0, Vec::len);
    let (big_date, sub_date) = if let Some((sy, sm, sd)) = parse_ymd(params.selected_date) {
        let wd = weekday_label(lang, sy, sm, sd);
        if lang.is_zh() {
            (format!("{sm}月{sd}日"), format!("{sy}年 · {wd}"))
        } else {
            (
                format!("{} {sd}", month_short_en(sm)),
                format!("{wd}, {sy}"),
            )
        }
    } else {
        (params.selected_date.to_owned(), String::new())
    };

    let date_header = div()
        .w_full()
        .flex()
        .items_center()
        .justify_between()
        .gap(p.sp(8.0))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(p.sp(2.0))
                .child(
                    div()
                        .text_size(p.sp(22.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(p.text_primary)
                        .child(big_date),
                )
                .when(!sub_date.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(p.sp(12.0))
                            .text_color(p.text_secondary)
                            .child(sub_date),
                    )
                }),
        )
        .when(day_count > 0, |d| d.child(pim_ui::count_chip(p, day_count, false)));

    // Day schedule card
    let mut schedule_card = pim_ui::section_card(p, tr(lang, "DAY SCHEDULE", "当日日程"));
    if let Some(items) = day_items {
        let mut list = div().flex().flex_col().gap(p.sp(4.0));
        for (idx, (ev, occ_start)) in items.iter().enumerate() {
            let dot = p.account_color(usize::from(ev.color_index));
            let eid = ev.id.clone();
            let on_ed = on_edit_event.clone();
            let is_editing = params.editing_id == Some(ev.id.as_str());
            let time_label = if ev.all_day {
                tr(lang, "All day", "全天").to_owned()
            } else {
                let dur = ev.end_epoch_ms.saturating_sub(ev.start_epoch_ms).max(0);
                format!(
                    "{} – {}",
                    format_hm_offset(*occ_start, tz),
                    format_hm_offset(occ_start.saturating_add(dur), tz)
                )
            };
            list = list.child(
                div()
                    .id(("cal-side-ev", idx))
                    .w_full()
                    .px(p.sp(8.0))
                    .py(p.sp(7.0))
                    .rounded(p.r_md)
                    .when(is_editing, |d| d.bg(p.selected))
                    .when(!is_editing, |d| d.hover(move |s| s.bg(hover_bg)))
                    .flex()
                    .items_center()
                    .gap(p.sp(8.0))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| on_ed(this, eid.clone(), cx)))
                    .child(
                        div()
                            .w(p.sp(3.0))
                            .h(p.sp(28.0))
                            .flex_shrink_0()
                            .rounded(p.r_pill)
                            .bg(dot),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(p.sp(2.0))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(p.sp(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if is_editing {
                                        p.accent
                                    } else {
                                        p.text_primary
                                    })
                                    .child(ev.title.clone()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(p.sp(8.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(p.sp(3.0))
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_secondary)
                                            .child(lucide_icon(
                                                ICON_CLOCK,
                                                p.sp(11.5),
                                                p.text_tertiary,
                                            ))
                                            .child(time_label),
                                    )
                                    .when(ev.recurrence != RecurrenceKind::None, |d| {
                                        d.child(lucide_icon(
                                            ICON_REPEAT,
                                            p.sp(11.5),
                                            p.text_tertiary,
                                        ))
                                    })
                                    .when(!ev.location.trim().is_empty(), |d| {
                                        d.child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(p.sp(3.0))
                                                .min_w_0()
                                                .text_size(p.sp(11.0))
                                                .text_color(p.text_tertiary)
                                                .child(lucide_icon(
                                                    ICON_MAP_PIN,
                                                    p.sp(11.5),
                                                    p.text_tertiary,
                                                ))
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .truncate()
                                                        .child(ev.location.clone()),
                                                ),
                                        )
                                    }),
                            ),
                    ),
            );
        }
        schedule_card = schedule_card.child(list);
    } else {
        schedule_card = schedule_card.child(
            div()
                .py(p.sp(4.0))
                .text_size(p.sp(12.0))
                .text_color(p.text_tertiary)
                .child(tr(lang, "No events scheduled for this day.", "当天暂无日程安排。")),
        );
    }

    // Form card 1: Event details
    let details_title = if params.editing_id.is_some() {
        tr(lang, "EDIT EVENT", "编辑日程")
    } else {
        tr(lang, "NEW EVENT", "新建日程")
    };
    let details_card = pim_ui::section_card(p, details_title)
        .child(pim_ui::field(
            p,
            tr(lang, "Title", "标题"),
            pim_ui::input_box(
                p,
                "cal-in-title",
                None,
                Input::new(params.title_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(pim_ui::field(
            p,
            tr(lang, "Date", "日期"),
            pim_ui::input_box(
                p,
                "cal-in-date",
                Some(ICON_CALENDAR),
                Input::new(params.date_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .py(p.sp(2.0))
                .child(
                    div()
                        .text_size(p.sp(12.0))
                        .text_color(p.text_secondary)
                        .child(tr(lang, "All-day event", "全天日程")),
                )
                .child(
                    pim_ui::switch(p, "cal-allday", params.all_day)
                        .on_click(cx.listener(move |this, _, _, cx| on_toggle_all_day(this, cx))),
                ),
        )
        .when(!params.all_day, |d| {
            d.child(
                div()
                    .w_full()
                    .flex()
                    .gap(p.sp(8.0))
                    .child(
                        div().flex_1().min_w_0().child(pim_ui::field(
                            p,
                            tr(lang, "Start", "开始"),
                            pim_ui::input_box(
                                p,
                                "cal-in-start",
                                Some(ICON_CLOCK),
                                Input::new(params.start_time_input)
                                    .small()
                                    .appearance(false)
                                    .bordered(false)
                                    .into_any_element(),
                            ),
                        )),
                    )
                    .child(
                        div().flex_1().min_w_0().child(pim_ui::field(
                            p,
                            tr(lang, "End", "结束"),
                            pim_ui::input_box(
                                p,
                                "cal-in-end",
                                Some(ICON_CLOCK),
                                Input::new(params.end_time_input)
                                    .small()
                                    .appearance(false)
                                    .bordered(false)
                                    .into_any_element(),
                            ),
                        )),
                    ),
            )
        });

    // Form card 2: Repeat & Reminder (segmented control)
    let mut rec_seg = pim_ui::segmented_track(p).w_full();
    for (idx, rec) in [
        RecurrenceKind::None,
        RecurrenceKind::Daily,
        RecurrenceKind::Weekly,
        RecurrenceKind::Monthly,
        RecurrenceKind::Yearly,
    ]
    .into_iter()
    .enumerate()
    {
        let on_r = on_set_recurrence.clone();
        rec_seg = rec_seg.child(
            pim_ui::segment_item(
                p,
                ("cal-rec", idx),
                short_recurrence_label(lang, rec),
                params.recurrence == rec,
            )
            .flex_1()
            .on_click(cx.listener(move |this, _, _, cx| on_r(this, rec, cx))),
        );
    }

    let repeat_card = pim_ui::section_card(p, tr(lang, "REPEAT & REMINDER", "重复与提醒"))
        .child(pim_ui::field(p, tr(lang, "Repeat", "重复规则"), rec_seg))
        .child(pim_ui::field(
            p,
            tr(lang, "Reminder (minutes before)", "提前提醒（分钟）"),
            pim_ui::input_box(
                p,
                "cal-in-rem",
                Some(ICON_BELL),
                Input::new(params.reminder_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ));

    // Form card 3: Location, notes & color palette
    let mut swatches = div().flex().items_center().gap(p.sp(8.0)).pt(p.sp(2.0));
    for cidx in 0u8..6 {
        let on_c = on_set_color.clone();
        let active = params.color_index % 6 == cidx;
        swatches = swatches.child(
            div()
                .id(("cal-color", usize::from(cidx)))
                .size(p.sp(22.0))
                .rounded(p.r_pill)
                .p(p.sp(2.0))
                .border_2()
                .border_color(if active {
                    p.text_primary
                } else {
                    p.raised
                })
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| on_c(this, cidx, cx)))
                .child(
                    div()
                        .size_full()
                        .rounded(p.r_pill)
                        .bg(p.account_color(usize::from(cidx))),
                ),
        );
    }

    let extra_card = pim_ui::section_card(p, tr(lang, "LOCATION & NOTES", "地点与备注"))
        .child(pim_ui::field(
            p,
            tr(lang, "Location", "地点"),
            pim_ui::input_box(
                p,
                "cal-in-loc",
                Some(ICON_MAP_PIN),
                Input::new(params.location_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(pim_ui::field(
            p,
            tr(lang, "Notes", "备注"),
            pim_ui::input_box(
                p,
                "cal-in-desc",
                None,
                Input::new(params.desc_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(pim_ui::field(p, tr(lang, "Color", "颜色标记"), swatches));

    let actions = pim_ui::action_bar(p)
        .child(
            pim_ui::primary_button(p, "cal-save", None, tr(lang, "Save Event", "保存日程"))
                .on_click(cx.listener(move |this, _, _, cx| on_save_event(this, cx))),
        )
        .when_some(params.source_message_id.map(str::to_owned), |d, mid| {
            d.child(
                pim_ui::ghost_button(
                    p,
                    "cal-src-msg",
                    Some(ICON_MAIL),
                    Some(tr(lang, "Email", "原邮件").into()),
                    false,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    on_open_source_msg(this, mid.clone(), cx)
                })),
            )
        })
        .child(div().flex_1())
        .when_some(params.editing_id.map(str::to_owned), |d, del_id| {
            d.child(
                pim_ui::danger_button(
                    p,
                    "cal-del",
                    Some(ICON_TRASH_2),
                    tr(lang, "Delete", "删除"),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    on_delete_event(this, del_id.clone(), cx)
                })),
            )
        });

    let mut inspector_col = div()
        .child(date_header)
        .child(schedule_card)
        .child(details_card)
        .child(repeat_card)
        .child(extra_card)
        .child(actions);
    if let Some((tone, note)) = params.note {
        inspector_col = inspector_col.child(pim_ui::note_banner(p, *tone, note.clone()));
    }
    let right_panel = pim_ui::inspector(p, "cal-side-scroll", params.scroll_handle, inspector_col);

    let ym_picker = params.picker_open.then(|| {
        let py = params.picker_year;
        let on_y_m5 = on_shift_picker_year.clone();
        let on_y_m1 = on_shift_picker_year.clone();
        let on_y_p1 = on_shift_picker_year.clone();
        let on_y_p5 = on_shift_picker_year;
        let on_this_year = on_pick_year_month.clone();
        let cur_ty = params.today_ymd.0;
        let cur_tm = params.today_ymd.1;

        let mut month_rows = div().flex().flex_col().gap(p.sp(6.0));
        for mr in 0..3usize {
            let mut row = div().flex().gap(p.sp(6.0));
            for mc in 0..4usize {
                let m = (mr * 4 + mc + 1) as u32;
                let is_cur = py == params.year && m == params.month;
                let is_now_m = py == cur_ty && m == cur_tm;
                let m_label = if lang.is_zh() {
                    format!("{m} 月")
                } else {
                    month_short_en(m).to_owned()
                };
                let cb_pick = on_pick_year_month.clone();
                let hv = p.hover_fill;
                row = row.child(
                    div()
                        .id(("cal-pick-m", m as usize))
                        .flex_1()
                        .h(p.sp(32.0))
                        .rounded(p.r_md)
                        .bg(if is_cur { p.accent } else { p.subtle_fill })
                        .border_1()
                        .border_color(if is_cur {
                            p.accent
                        } else if is_now_m {
                            p.status_info
                        } else {
                            p.border_subtle
                        })
                        .when(!is_cur, |d| d.hover(move |s| s.bg(hv)))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(p.sp(12.0))
                        .font_weight(if is_cur {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(if is_cur {
                            p.text_on_accent
                        } else if is_now_m {
                            p.accent
                        } else {
                            p.text_primary
                        })
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cb_pick(this, py, m, cx);
                        }))
                        .child(m_label),
                );
            }
            month_rows = month_rows.child(row);
        }

        div()
            .id("cal-ym-picker-card")
            .w(p.sp(290.0))
            .p(p.sp(12.0))
            .rounded(p.r_lg)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_strong)
            .flex()
            .flex_col()
            .gap(p.sp(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(p.sp(4.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(2.0))
                            .child(
                                pim_ui::ghost_button(
                                    p,
                                    "cal-pick-y-m5",
                                    None,
                                    Some("«".into()),
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| on_y_m5(this, -5, cx))),
                            )
                            .child(
                                pim_ui::ghost_button(
                                    p,
                                    "cal-pick-y-m1",
                                    Some(ICON_CHEVRON_LEFT),
                                    None,
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| on_y_m1(this, -1, cx))),
                            ),
                    )
                    .child(
                        div()
                            .text_size(p.sp(14.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child(if lang.is_zh() {
                                format!("{py} 年")
                            } else {
                                py.to_string()
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(2.0))
                            .child(
                                pim_ui::ghost_button(
                                    p,
                                    "cal-pick-y-p1",
                                    Some(ICON_CHEVRON_RIGHT),
                                    None,
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| on_y_p1(this, 1, cx))),
                            )
                            .child(
                                pim_ui::ghost_button(
                                    p,
                                    "cal-pick-y-p5",
                                    None,
                                    Some("»".into()),
                                    false,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| on_y_p5(this, 5, cx))),
                            ),
                    ),
            )
            .child(month_rows)
            .child(
                div().flex().justify_end().child(
                    pim_ui::ghost_button(
                        p,
                        "cal-pick-this-month",
                        None,
                        Some(tr(lang, "This Month", "回到本月").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        on_this_year(this, cur_ty, cur_tm, cx);
                    })),
                ),
            )
    });

    div()
        .relative()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(p.list)
        .flex()
        .flex_col()
        .child(toolbar)
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .child(left_grid)
                .child(right_panel),
        )
        .when_some(ym_picker, |d, card| {
            d.child(
                div()
                    .absolute()
                    .occlude()
                    .top(p.sp(pim_ui::TOOLBAR_H + 4.0))
                    .left(p.sp(16.0))
                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_down(gpui::MouseButton::Right, |_, _, cx| cx.stop_propagation())
                    .child(card),
            )
        })
        .into_any_element()
}
