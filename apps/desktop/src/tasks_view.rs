//! Local SQLCipher-encrypted Tasks workspace (`ui_design_plan_v1.1.md` §5.8.3).
//! Folder-sidebar style navigation rail with live counts, flat scannable rows with circular
//! checkboxes, centered empty state, and scrollable grouped inspector with segmented controls.
//! Zero raw hex colors, zero hardcoded numeric corner radii, strict EN/zh-CN bilingual UI.

use crate::icons::{
    ICON_ALERT_TRIANGLE, ICON_BELL, ICON_CALENDAR, ICON_CHECK_SQUARE, ICON_CLOCK, ICON_FLAG,
    ICON_INBOX, ICON_MAIL, ICON_PLUS, ICON_SUN, ICON_TRASH_2, lucide_icon,
};
use crate::pim_ui;
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Entity, FontWeight, InteractiveElement, IntoElement, ParentElement,
    ScrollHandle, StatefulInteractiveElement, Styled, div, prelude::FluentBuilder as _,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState};
use gpui_component::scroll::Scrollbar;
use mail_core::domain::{TaskFilter, TaskPriority, TaskRecord, TaskStatus, UiLanguage};
use mail_core::presentation::{
    BadgeTone, FolderKind, format_ymd_hm_offset, format_ymd_offset, task_filter_label,
    task_priority_label, task_status_label, tr,
};

pub struct TasksViewParams<'a> {
    pub lang: UiLanguage,
    pub tz_offset_secs: i64,
    pub now_ms: i64,
    pub filter: TaskFilter,
    pub filter_counts: [usize; 6],
    pub tasks: &'a [TaskRecord],
    pub editing_id: Option<&'a str>,
    pub status: TaskStatus,
    pub priority: TaskPriority,
    pub source_message_id: Option<&'a str>,
    pub note: Option<&'a (BadgeTone, String)>,
    pub title_input: &'a Entity<InputState>,
    pub due_date_input: &'a Entity<InputState>,
    pub reminder_time_input: &'a Entity<InputState>,
    pub notes_input: &'a Entity<InputState>,
    pub list_scroll_handle: &'a ScrollHandle,
    pub inspector_scroll_handle: &'a ScrollHandle,
}

#[allow(clippy::too_many_arguments)]
pub fn render_tasks_view<V: 'static>(
    params: TasksViewParams<'_>,
    p: &TmailPalette,
    on_set_filter: impl Fn(&mut V, TaskFilter, &mut Context<V>) + 'static + Clone,
    on_new_task: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_select_task: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_toggle_done: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_set_status: impl Fn(&mut V, TaskStatus, &mut Context<V>) + 'static + Clone,
    on_set_priority: impl Fn(&mut V, TaskPriority, &mut Context<V>) + 'static + Clone,
    on_save_task: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_delete_task: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_open_source_msg: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    cx: &mut Context<V>,
) -> AnyElement {
    let lang = params.lang;
    let tz = params.tz_offset_secs;
    let hover_bg = p.hover_fill;

    // Left 216 px navigation rail matching the folder sidebar (§5.3 + §5.8.3)
    let on_new_nav = on_new_task.clone();
    let mut nav_col = div()
        .w(p.sp(pim_ui::NAV_W))
        .flex_shrink_0()
        .h_full()
        .p(p.sp(12.0))
        .bg(p.sidebar)
        .border_r_1()
        .border_color(p.border_subtle)
        .flex()
        .flex_col()
        .gap(p.sp(8.0))
        .child(
            div()
                .px(p.sp(4.0))
                .py(p.sp(4.0))
                .child(pim_ui::toolbar_title(
                    p,
                    ICON_CHECK_SQUARE,
                    tr(lang, "Tasks", "任务待办"),
                )),
        )
        .child(
            pim_ui::primary_button(
                p,
                "task-new",
                Some(ICON_PLUS),
                tr(lang, "New Task", "新建任务"),
            )
            .w_full()
            .h(p.sp(34.0))
            .on_click(cx.listener(move |this, _, _, cx| on_new_nav(this, cx))),
        )
        .child(
            div()
                .pt(p.sp(6.0))
                .px(p.sp(6.0))
                .child(pim_ui::caption(p, tr(lang, "LISTS", "任务清单"))),
        );

    let filter_specs = [
        (
            TaskFilter::AllOpen,
            ICON_INBOX,
            p.folder_color(FolderKind::Inbox),
            false,
        ),
        (
            TaskFilter::Today,
            ICON_SUN,
            p.folder_color(FolderKind::Starred),
            false,
        ),
        (
            TaskFilter::Upcoming,
            ICON_CLOCK,
            p.folder_color(FolderKind::Sent),
            false,
        ),
        (TaskFilter::Overdue, ICON_ALERT_TRIANGLE, p.status_warning, true),
        (TaskFilter::HighPriority, ICON_FLAG, p.status_danger, false),
        (
            TaskFilter::Completed,
            ICON_CHECK_SQUARE,
            p.status_success,
            false,
        ),
    ];
    let mut nav_rows = div().flex().flex_col().gap(p.sp(2.0));
    for (idx, (flt, icon, color, warn)) in filter_specs.into_iter().enumerate() {
        let on_f = on_set_filter.clone();
        nav_rows = nav_rows.child(
            pim_ui::nav_row(
                p,
                ("task-flt", idx),
                icon,
                color,
                task_filter_label(lang, flt),
                Some(params.filter_counts[idx]),
                warn,
                params.filter == flt,
            )
            .on_click(cx.listener(move |this, _, _, cx| on_f(this, flt, cx))),
        );
    }
    nav_col = nav_col.child(nav_rows);

    // Middle list toolbar + flat rows (single New Task CTA lives in the left nav rail)
    let list_toolbar = pim_ui::toolbar(p).child(
        div()
            .flex()
            .items_center()
            .gap(p.sp(8.0))
            .child(
                div()
                    .text_size(p.sp(15.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(p.text_primary)
                    .child(task_filter_label(lang, params.filter)),
            )
            .child(pim_ui::count_chip(
                p,
                params.tasks.len(),
                params.filter == TaskFilter::Overdue && !params.tasks.is_empty(),
            )),
    );

    let mut list_inner = div()
        .id("tasks-list-scroll")
        .overflow_y_scroll()
        .track_scroll(params.list_scroll_handle)
        .size_full()
        .py(p.sp(8.0))
        .pr(p.sp(14.0))
        .flex()
        .flex_col();

    if params.tasks.is_empty() {
        let _ = on_new_task;
        let (empty_title, empty_body) = match params.filter {
            TaskFilter::Completed => (
                tr(lang, "No completed tasks yet", "暂无已完成的任务"),
                tr(
                    lang,
                    "Checked tasks will appear here for reference.",
                    "勾选完成的任务会归档到这里，方便随时回顾。",
                ),
            ),
            TaskFilter::Overdue => (
                tr(lang, "All caught up", "没有逾期任务"),
                tr(
                    lang,
                    "None of your open tasks are past their due date.",
                    "当前所有未完成任务均未逾期，保持得很好。",
                ),
            ),
            _ => (
                tr(lang, "No tasks in this list", "当前清单暂无任务"),
                tr(
                    lang,
                    "Use '+ New Task' on the left or convert any email from the reader toolbar.",
                    "使用左侧「新建任务」，或在邮件阅读栏一键「转为待办」。",
                ),
            ),
        };
        list_inner = list_inner.child(pim_ui::empty_state(
            p,
            ICON_CHECK_SQUARE,
            empty_title,
            empty_body,
        ));
    } else {
        for (idx, t) in params.tasks.iter().enumerate() {
            let tid_sel = t.id.clone();
            let tid_tog = t.id.clone();
            let on_sel = on_select_task.clone();
            let on_tog = on_toggle_done.clone();
            let is_done = t.status == TaskStatus::Done;
            let is_sel = params.editing_id == Some(t.id.as_str());
            let pri_color = match t.priority {
                TaskPriority::High => p.status_danger,
                TaskPriority::Medium => p.accent,
                TaskPriority::Low => p.text_tertiary,
            };
            let is_overdue = !is_done && t.due_epoch_ms.is_some_and(|d| d < params.now_ms);
            let accent = p.accent;

            let row = div()
                .id(("task-row", idx))
                .mx(p.sp(8.0))
                .px(p.sp(12.0))
                .py(p.sp(10.0))
                .min_h(p.sp(56.0))
                .rounded(p.r_md)
                .when(is_sel, |d| d.bg(p.selected))
                .when(!is_sel, |d| {
                    d.border_b_1()
                        .border_color(p.border_subtle)
                        .hover(move |s| s.bg(hover_bg))
                })
                .flex()
                .items_center()
                .gap(p.sp(12.0))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| on_sel(this, tid_sel.clone(), cx)))
                .child(
                    div()
                        .id(("task-chk", idx))
                        .size(p.sp(18.0))
                        .flex_shrink_0()
                        .rounded(p.r_pill)
                        .when(is_done, |d| {
                            d.bg(p.accent).border_1().border_color(p.accent)
                        })
                        .when(!is_done, |d| {
                            d.border_1()
                                .border_color(p.border_strong)
                                .hover(move |s| s.border_color(accent))
                        })
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(p.sp(11.0))
                        .text_color(p.text_on_accent)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_tog(this, tid_tog.clone(), cx);
                            cx.stop_propagation();
                        }))
                        .child(if is_done { "✓" } else { "" }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(p.sp(3.0))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(p.sp(13.0))
                                .when(!is_done, |d| d.font_weight(FontWeight::MEDIUM))
                                .text_color(if is_done {
                                    p.text_tertiary
                                } else {
                                    p.text_primary
                                })
                                .child(t.title.clone()),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(p.sp(10.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(4.0))
                                        .text_size(p.sp(11.0))
                                        .text_color(pri_color)
                                        .child(
                                            div()
                                                .size(p.sp(6.0))
                                                .rounded(p.r_pill)
                                                .bg(pri_color),
                                        )
                                        .child(task_priority_label(lang, t.priority)),
                                )
                                .when_some(t.due_epoch_ms, |d, due| {
                                    let c = if is_overdue {
                                        p.status_warning
                                    } else {
                                        p.text_secondary
                                    };
                                    d.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(p.sp(4.0))
                                            .text_size(p.sp(11.0))
                                            .text_color(c)
                                            .child(lucide_icon(ICON_CALENDAR, p.sp(11.5), c))
                                            .child(format_ymd_offset(due, tz)),
                                    )
                                })
                                .when_some(t.reminder_epoch_ms, |d, rem| {
                                    d.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(p.sp(4.0))
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_tertiary)
                                            .child(lucide_icon(
                                                ICON_BELL,
                                                p.sp(11.5),
                                                p.text_tertiary,
                                            ))
                                            .child(format_ymd_hm_offset(rem, tz)),
                                    )
                                })
                                .when(t.source_message_id.is_some(), |d| {
                                    d.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(p.sp(4.0))
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_tertiary)
                                            .child(lucide_icon(
                                                ICON_MAIL,
                                                p.sp(11.5),
                                                p.text_tertiary,
                                            ))
                                            .child(tr(lang, "Email", "原邮件")),
                                    )
                                }),
                        ),
                );
            list_inner = list_inner.child(row);
        }
    }

    let list_panel = div()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(p.list)
        .flex()
        .flex_col()
        .child(list_toolbar)
        .child(
            div()
                .relative()
                .flex_1()
                .min_h_0()
                .w_full()
                .child(list_inner)
                .child(Scrollbar::vertical(params.list_scroll_handle)),
        );

    // Right 340 px scrollable inspector (§5.8.3)
    let st_tone = match params.status {
        TaskStatus::Done => BadgeTone::Success,
        TaskStatus::InProgress => BadgeTone::Info,
        TaskStatus::Todo => BadgeTone::Neutral,
    };
    let (sbg, sfg, sbdr) = p.badge_colors(st_tone);
    let inspector_header = div()
        .w_full()
        .flex()
        .items_center()
        .justify_between()
        .gap(p.sp(8.0))
        .child(
            div()
                .text_size(p.sp(15.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_primary)
                .child(if params.editing_id.is_some() {
                    tr(lang, "Edit Task", "编辑任务")
                } else {
                    tr(lang, "New Task", "新建任务")
                }),
        )
        .child(
            div()
                .px(p.sp(8.0))
                .py(p.sp(2.0))
                .rounded(p.r_pill)
                .bg(sbg)
                .border_1()
                .border_color(sbdr)
                .text_size(p.sp(11.0))
                .text_color(sfg)
                .child(task_status_label(lang, params.status)),
        );

    let basic_card = pim_ui::section_card(p, tr(lang, "BASIC INFO", "基本信息"))
        .child(pim_ui::field(
            p,
            tr(lang, "Title", "标题"),
            pim_ui::input_box(
                p,
                "task-in-title",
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
            tr(lang, "Notes", "备注"),
            pim_ui::input_box(
                p,
                "task-in-notes",
                None,
                Input::new(params.notes_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ));

    let mut status_seg = pim_ui::segmented_track(p).w_full();
    for (idx, st) in [TaskStatus::Todo, TaskStatus::InProgress, TaskStatus::Done]
        .into_iter()
        .enumerate()
    {
        let on_st = on_set_status.clone();
        status_seg = status_seg.child(
            pim_ui::segment_item(
                p,
                ("task-st", idx),
                task_status_label(lang, st),
                params.status == st,
            )
            .flex_1()
            .on_click(cx.listener(move |this, _, _, cx| on_st(this, st, cx))),
        );
    }

    let mut prio_seg = pim_ui::segmented_track(p).w_full();
    for (idx, pr) in [TaskPriority::Low, TaskPriority::Medium, TaskPriority::High]
        .into_iter()
        .enumerate()
    {
        let on_pr = on_set_priority.clone();
        prio_seg = prio_seg.child(
            pim_ui::segment_item(
                p,
                ("task-pr", idx),
                task_priority_label(lang, pr),
                params.priority == pr,
            )
            .flex_1()
            .on_click(cx.listener(move |this, _, _, cx| on_pr(this, pr, cx))),
        );
    }

    let state_card = pim_ui::section_card(p, tr(lang, "STATUS & PRIORITY", "状态与优先级"))
        .child(pim_ui::field(p, tr(lang, "Status", "状态"), status_seg))
        .child(pim_ui::field(p, tr(lang, "Priority", "优先级"), prio_seg));

    let schedule_card = pim_ui::section_card(p, tr(lang, "SCHEDULE", "时间安排"))
        .child(pim_ui::field(
            p,
            tr(lang, "Due date", "截止日期"),
            pim_ui::input_box(
                p,
                "task-in-due",
                Some(ICON_CALENDAR),
                Input::new(params.due_date_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(pim_ui::field(
            p,
            tr(lang, "Reminder", "提醒时间"),
            pim_ui::input_box(
                p,
                "task-in-rem",
                Some(ICON_BELL),
                Input::new(params.reminder_time_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ));

    let actions = pim_ui::action_bar(p)
        .child(
            pim_ui::primary_button(p, "task-save", None, tr(lang, "Save Task", "保存任务"))
                .on_click(cx.listener(move |this, _, _, cx| on_save_task(this, cx))),
        )
        .when_some(params.source_message_id.map(str::to_owned), |d, mid| {
            d.child(
                pim_ui::ghost_button(
                    p,
                    "task-src-msg",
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
                    "task-del",
                    Some(ICON_TRASH_2),
                    tr(lang, "Delete", "删除"),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    on_delete_task(this, del_id.clone(), cx)
                })),
            )
        });

    let mut inspector_col = div()
        .child(inspector_header)
        .child(basic_card)
        .child(state_card)
        .child(schedule_card)
        .child(actions);
    if let Some((tone, note)) = params.note {
        inspector_col = inspector_col.child(pim_ui::note_banner(p, *tone, note.clone()));
    }
    let editor_panel = pim_ui::inspector(
        p,
        "task-editor-scroll",
        params.inspector_scroll_handle,
        inspector_col,
    );

    div()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(p.list)
        .flex()
        .child(nav_col)
        .child(list_panel)
        .child(editor_panel)
        .into_any_element()
}
