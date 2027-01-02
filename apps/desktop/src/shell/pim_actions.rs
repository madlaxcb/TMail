//! GPUI shell state, actions, reminder watcher, and view wiring for V2.7-A PIM
//! (Calendar, Tasks, Contacts) — 100% local SQLCipher storage, zero new network egress.

use super::{ActiveTab, TmailShell};
use crate::calendar_view::{CalendarViewParams, render_calendar_view};
use crate::contacts_view::{ContactsViewParams, render_contacts_view};
use crate::tasks_view::{TasksViewParams, render_tasks_view};
use gpui::{
    AnyElement, AppContext as _, Context, Entity, PathPromptOptions, ScrollHandle, Subscription,
    Window,
};
use gpui_component::input::{InputEvent, InputState};
use mail_app_host::storage_bridge::LocalMailVault;
use mail_core::domain::{
    CalendarEventRecord, ContactRecord, RecurrenceKind, TaskFilter, TaskPriority, TaskRecord,
    TaskStatus,
};
use mail_core::presentation::{
    BadgeTone, add_months, epoch_ms_to_ymd_hms_offset, format_hm_offset, format_ymd_hm_offset,
    format_ymd_offset, parse_hm, parse_local_date_time_offset, parse_ymd, tr, ymd_hms_to_epoch_ms,
};
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_LOCAL_AVATAR_BYTES: u64 = 2 * 1024 * 1024;

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn compute_task_filter_counts(vault: &LocalMailVault, tz_offset_secs: i64) -> [usize; 6] {
    let now_ms = now_epoch_ms();
    let (ty, tm, td, _, _, _) = epoch_ms_to_ymd_hms_offset(now_ms, tz_offset_secs);
    let today_start = ymd_hms_to_epoch_ms(ty, tm, td, 0, 0, 0, tz_offset_secs);
    let today_end = today_start.saturating_add(86_400_000).saturating_sub(1);
    let open = vault
        .list_tasks(TaskFilter::AllOpen, tz_offset_secs)
        .unwrap_or_default();
    let completed = vault
        .list_tasks(TaskFilter::Completed, tz_offset_secs)
        .unwrap_or_default();
    let mut today = 0usize;
    let mut upcoming = 0usize;
    let mut overdue = 0usize;
    let mut high = 0usize;
    for t in &open {
        if t.priority == TaskPriority::High {
            high += 1;
        }
        if let Some(d) = t.due_epoch_ms {
            if d < today_start {
                overdue += 1;
            } else if d <= today_end {
                today += 1;
            } else {
                upcoming += 1;
            }
        }
    }
    [open.len(), today, upcoming, overdue, high, completed.len()]
}

pub(crate) struct PimShellState {
    pub tz_offset_secs: i64,
    pub today_ymd: (i32, u32, u32),

    // Calendar
    pub cal_year: i32,
    pub cal_month: u32,
    pub cal_picker_open: bool,
    pub cal_picker_year: i32,
    pub cal_selected_date: String,
    pub cal_events: Vec<CalendarEventRecord>,
    pub cal_editing_id: Option<String>,
    pub cal_all_day: bool,
    pub cal_recurrence: RecurrenceKind,
    pub cal_color_index: u8,
    pub cal_source_message_id: Option<String>,
    pub cal_ics_uid: Option<String>,
    pub cal_note: Option<(BadgeTone, String)>,
    pub cal_scroll_handle: ScrollHandle,
    pub cal_title_input: Entity<InputState>,
    pub cal_date_input: Entity<InputState>,
    pub cal_start_input: Entity<InputState>,
    pub cal_end_input: Entity<InputState>,
    pub cal_loc_input: Entity<InputState>,
    pub cal_desc_input: Entity<InputState>,
    pub cal_rem_input: Entity<InputState>,
    pub cal_pending_sync: bool,

    // Tasks
    pub task_filter: TaskFilter,
    pub task_filter_counts: [usize; 6],
    pub tasks: Vec<TaskRecord>,
    pub task_editing_id: Option<String>,
    pub task_status: TaskStatus,
    pub task_priority: TaskPriority,
    pub task_source_message_id: Option<String>,
    pub task_note: Option<(BadgeTone, String)>,
    pub task_scroll_handle: ScrollHandle,
    pub task_editor_scroll_handle: ScrollHandle,
    pub task_title_input: Entity<InputState>,
    pub task_due_input: Entity<InputState>,
    pub task_rem_input: Entity<InputState>,
    pub task_notes_input: Entity<InputState>,
    pub task_pending_sync: bool,

    // Contacts
    pub contacts: Vec<ContactRecord>,
    pub contact_starred_only: bool,
    pub contact_search_query: String,
    pub contact_selected_ids: HashSet<String>,
    pub contact_pending_batch_delete: bool,
    pub contact_editing_id: Option<String>,
    pub contact_starred: bool,
    pub contact_local_avatar_path: Option<String>,
    pub contact_note: Option<(BadgeTone, String)>,
    pub contact_scroll_handle: ScrollHandle,
    pub contact_editor_scroll_handle: ScrollHandle,
    pub contact_search_input: Entity<InputState>,
    pub contact_name_input: Entity<InputState>,
    pub contact_email_input: Entity<InputState>,
    pub contact_phone_input: Entity<InputState>,
    pub contact_org_input: Entity<InputState>,
    pub contact_group_input: Entity<InputState>,
    pub contact_notes_input: Entity<InputState>,
    pub contact_pending_sync: bool,
    pub known_contact_emails: HashSet<String>,

    pub _subscriptions: Vec<Subscription>,
}

/// Snapshot of PIM tables loaded asynchronously off the UI thread after first paint.
pub(crate) struct PimHydrationSnapshot {
    pub cal_events: Vec<CalendarEventRecord>,
    pub tasks: Vec<TaskRecord>,
    pub task_filter_counts: [usize; 6],
    pub contacts: Vec<ContactRecord>,
    pub known_contact_emails: HashSet<String>,
}

pub(crate) fn hydrate_pim_snapshot(
    vault: &LocalMailVault,
    tz: i64,
    year: i32,
    month: u32,
) -> PimHydrationSnapshot {
    let cal_events = vault
        .list_calendar_events_for_month(year, month, tz)
        .unwrap_or_default();
    let tasks = vault.list_tasks(TaskFilter::AllOpen, tz).unwrap_or_default();
    let task_filter_counts = compute_task_filter_counts(vault, tz);
    let contacts = vault.list_contacts("", false).unwrap_or_default();
    let known_contact_emails = vault.list_contact_emails().unwrap_or_default();
    PimHydrationSnapshot {
        cal_events,
        tasks,
        task_filter_counts,
        contacts,
        known_contact_emails,
    }
}

impl PimShellState {
    /// Initializes PIM GPUI state with zero SQL queries for instant window open.
    /// Background startup hydration calls `hydrate_pim_snapshot` shortly after first paint.
    pub fn init_fast(window: &mut Window, cx: &mut Context<TmailShell>) -> Self {
        let tz = mail_platform::local_utc_offset_secs();
        let now_ms = now_epoch_ms();
        let (ty, tm, td, _, _, _) = epoch_ms_to_ymd_hms_offset(now_ms, tz);
        let today_str = format!("{ty:04}-{tm:02}-{td:02}");

        let cal_events = Vec::new();
        let tasks = Vec::new();
        let task_filter_counts = [0usize; 6];
        let contacts = Vec::new();
        let known_contact_emails = HashSet::new();

        let cal_title_input = cx.new(|cx| InputState::new(window, cx));
        let cal_date_init = today_str.clone();
        let cal_date_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx);
            st.set_value(cal_date_init, window, cx);
            st
        });
        let cal_start_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx);
            st.set_value("09:00".to_owned(), window, cx);
            st
        });
        let cal_end_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx);
            st.set_value("10:00".to_owned(), window, cx);
            st
        });
        let cal_loc_input = cx.new(|cx| InputState::new(window, cx));
        let cal_desc_input = cx.new(|cx| InputState::new(window, cx));
        let cal_rem_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx);
            st.set_value("15".to_owned(), window, cx);
            st
        });

        let task_title_input = cx.new(|cx| InputState::new(window, cx));
        let task_due_input = cx.new(|cx| InputState::new(window, cx));
        let task_rem_input = cx.new(|cx| InputState::new(window, cx));
        let task_notes_input = cx.new(|cx| InputState::new(window, cx));

        let contact_search_input = cx.new(|cx| InputState::new(window, cx));
        let contact_name_input = cx.new(|cx| InputState::new(window, cx));
        let contact_email_input = cx.new(|cx| InputState::new(window, cx));
        let contact_phone_input = cx.new(|cx| InputState::new(window, cx));
        let contact_org_input = cx.new(|cx| InputState::new(window, cx));
        let contact_group_input = cx.new(|cx| InputState::new(window, cx));
        let contact_notes_input = cx.new(|cx| InputState::new(window, cx));

        let sub = cx.subscribe_in(&contact_search_input, window, |this, state, ev, _win, cx| {
            if matches!(ev, InputEvent::Change) {
                this.pim.contact_search_query = state.read(cx).value().to_string();
                this.refresh_contacts();
                cx.notify();
            }
        });

        Self {
            tz_offset_secs: tz,
            today_ymd: (ty, tm, td),
            cal_year: ty,
            cal_month: tm,
            cal_picker_open: false,
            cal_picker_year: ty,
            cal_selected_date: today_str,
            cal_events,
            cal_editing_id: None,
            cal_all_day: false,
            cal_recurrence: RecurrenceKind::None,
            cal_color_index: 0,
            cal_source_message_id: None,
            cal_ics_uid: None,
            cal_note: None,
            cal_scroll_handle: ScrollHandle::new(),
            cal_title_input,
            cal_date_input,
            cal_start_input,
            cal_end_input,
            cal_loc_input,
            cal_desc_input,
            cal_rem_input,
            cal_pending_sync: false,
            task_filter: TaskFilter::AllOpen,
            task_filter_counts,
            tasks,
            task_editing_id: None,
            task_status: TaskStatus::Todo,
            task_priority: TaskPriority::Medium,
            task_source_message_id: None,
            task_note: None,
            task_scroll_handle: ScrollHandle::new(),
            task_editor_scroll_handle: ScrollHandle::new(),
            task_title_input,
            task_due_input,
            task_rem_input,
            task_notes_input,
            task_pending_sync: false,
            contacts,
            contact_starred_only: false,
            contact_search_query: String::new(),
            contact_selected_ids: HashSet::new(),
            contact_pending_batch_delete: false,
            contact_editing_id: None,
            contact_starred: false,
            contact_local_avatar_path: None,
            contact_note: None,
            contact_scroll_handle: ScrollHandle::new(),
            contact_editor_scroll_handle: ScrollHandle::new(),
            contact_search_input,
            contact_name_input,
            contact_email_input,
            contact_phone_input,
            contact_org_input,
            contact_group_input,
            contact_notes_input,
            contact_pending_sync: false,
            known_contact_emails,
            _subscriptions: vec![sub],
        }
    }
}

impl TmailShell {
    pub(crate) fn refresh_pim_placeholders(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.settings.language;
        let set = |ent: &Entity<InputState>,
                   en: &'static str,
                   zh: &'static str,
                   window: &mut Window,
                   cx: &mut Context<Self>| {
            let txt = tr(lang, en, zh);
            ent.update(cx, |s, cx| s.set_placeholder(txt, window, cx));
        };
        // Calendar
        set(&self.pim.cal_title_input, "Event title...", "日程标题…", window, cx);
        set(&self.pim.cal_date_input, "Date (YYYY-MM-DD)", "日期 (YYYY-MM-DD)", window, cx);
        set(&self.pim.cal_start_input, "Start (HH:MM)", "开始 (HH:MM)", window, cx);
        set(&self.pim.cal_end_input, "End (HH:MM)", "结束 (HH:MM)", window, cx);
        set(&self.pim.cal_loc_input, "Location (optional)...", "地点（可选）…", window, cx);
        set(&self.pim.cal_rem_input, "Reminder minutes before (e.g. 15)", "提前提醒分钟数（如 15）", window, cx);
        set(&self.pim.cal_desc_input, "Description / notes...", "备注 / 说明…", window, cx);
        // Tasks
        set(&self.pim.task_title_input, "Task title...", "任务标题…", window, cx);
        set(&self.pim.task_due_input, "Due date (YYYY-MM-DD, optional)", "截止日期 (YYYY-MM-DD，可选)", window, cx);
        set(&self.pim.task_rem_input, "Reminder (YYYY-MM-DD HH:MM, optional)", "提醒时间 (YYYY-MM-DD HH:MM，可选)", window, cx);
        set(&self.pim.task_notes_input, "Task notes...", "任务备注…", window, cx);
        // Contacts
        set(&self.pim.contact_search_input, "Search contacts...", "搜索联系人…", window, cx);
        set(&self.pim.contact_name_input, "Display name...", "姓名 / 显示名…", window, cx);
        set(&self.pim.contact_email_input, "Email address...", "电子邮箱…", window, cx);
        set(&self.pim.contact_phone_input, "Phone (optional)...", "电话（可选）…", window, cx);
        set(&self.pim.contact_org_input, "Organization (optional)...", "公司 / 组织（可选）…", window, cx);
        set(&self.pim.contact_group_input, "Group (optional)...", "分组（可选）…", window, cx);
        set(&self.pim.contact_notes_input, "Notes...", "备注…", window, cx);
    }

    pub(crate) fn refresh_calendar_events(&mut self) {
        self.pim.cal_events = self
            .vault
            .list_calendar_events_for_month(
                self.pim.cal_year,
                self.pim.cal_month,
                self.pim.tz_offset_secs,
            )
            .unwrap_or_default();
    }

    pub(crate) fn refresh_tasks(&mut self) {
        let tz = self.pim.tz_offset_secs;
        self.pim.tasks = self
            .vault
            .list_tasks(self.pim.task_filter, tz)
            .unwrap_or_default();
        self.pim.task_filter_counts = compute_task_filter_counts(&self.vault, tz);
    }

    pub(crate) fn refresh_contacts(&mut self) {
        self.pim.contacts = self
            .vault
            .list_contacts(
                &self.pim.contact_search_query,
                self.pim.contact_starred_only,
            )
            .unwrap_or_default();
        self.pim.known_contact_emails = self.vault.list_contact_emails().unwrap_or_default();
    }

    pub(crate) fn sync_pim_inputs_if_needed(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pim.cal_pending_sync {
            self.pim.cal_pending_sync = false;
            let tz = self.pim.tz_offset_secs;
            let ev = self
                .pim
                .cal_editing_id
                .as_deref()
                .and_then(|id| self.pim.cal_events.iter().find(|e| e.id == id))
                .cloned();
            if let Some(ev) = ev {
                let d_str = format_ymd_offset(ev.start_epoch_ms, tz);
                let s_str = format_hm_offset(ev.start_epoch_ms, tz);
                let e_str = format_hm_offset(ev.end_epoch_ms, tz);
                let rem_str = ev.reminder_minutes.map(|m| m.to_string()).unwrap_or_default();
                self.pim.cal_title_input.update(cx, |s, cx| s.set_value(ev.title, window, cx));
                self.pim.cal_date_input.update(cx, |s, cx| s.set_value(d_str, window, cx));
                self.pim.cal_start_input.update(cx, |s, cx| s.set_value(s_str, window, cx));
                self.pim.cal_end_input.update(cx, |s, cx| s.set_value(e_str, window, cx));
                self.pim.cal_loc_input.update(cx, |s, cx| s.set_value(ev.location, window, cx));
                self.pim.cal_desc_input.update(cx, |s, cx| s.set_value(ev.description, window, cx));
                self.pim.cal_rem_input.update(cx, |s, cx| s.set_value(rem_str, window, cx));
            } else {
                let sel_date = self.pim.cal_selected_date.clone();
                self.pim.cal_title_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.cal_date_input.update(cx, |s, cx| s.set_value(sel_date, window, cx));
                self.pim.cal_start_input.update(cx, |s, cx| s.set_value("09:00".to_owned(), window, cx));
                self.pim.cal_end_input.update(cx, |s, cx| s.set_value("10:00".to_owned(), window, cx));
                self.pim.cal_loc_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.cal_desc_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.cal_rem_input.update(cx, |s, cx| s.set_value("15".to_owned(), window, cx));
            }
        }

        if self.pim.task_pending_sync {
            self.pim.task_pending_sync = false;
            let tz = self.pim.tz_offset_secs;
            let task = self
                .pim
                .task_editing_id
                .as_deref()
                .and_then(|id| self.pim.tasks.iter().find(|t| t.id == id))
                .cloned();
            if let Some(t) = task {
                let due_str = t
                    .due_epoch_ms
                    .map(|ms| format_ymd_offset(ms, tz))
                    .unwrap_or_default();
                let rem_str = t
                    .reminder_epoch_ms
                    .map(|ms| format_ymd_hm_offset(ms, tz))
                    .unwrap_or_default();
                self.pim.task_title_input.update(cx, |s, cx| s.set_value(t.title, window, cx));
                self.pim.task_due_input.update(cx, |s, cx| s.set_value(due_str, window, cx));
                self.pim.task_rem_input.update(cx, |s, cx| s.set_value(rem_str, window, cx));
                self.pim.task_notes_input.update(cx, |s, cx| s.set_value(t.notes, window, cx));
            } else {
                self.pim.task_title_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.task_due_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.task_rem_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.task_notes_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
            }
        }

        if self.pim.contact_pending_sync {
            self.pim.contact_pending_sync = false;
            let cnt = self
                .pim
                .contact_editing_id
                .as_deref()
                .and_then(|id| self.pim.contacts.iter().find(|c| c.id == id))
                .cloned();
            if let Some(c) = cnt {
                self.pim.contact_name_input.update(cx, |s, cx| s.set_value(c.display_name, window, cx));
                self.pim.contact_email_input.update(cx, |s, cx| s.set_value(c.email, window, cx));
                self.pim.contact_phone_input.update(cx, |s, cx| s.set_value(c.phone, window, cx));
                self.pim.contact_org_input.update(cx, |s, cx| s.set_value(c.organization, window, cx));
                self.pim.contact_group_input.update(cx, |s, cx| s.set_value(c.group_name, window, cx));
                self.pim.contact_notes_input.update(cx, |s, cx| s.set_value(c.notes, window, cx));
            } else {
                self.pim.contact_name_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.contact_email_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.contact_phone_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.contact_org_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.contact_group_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                self.pim.contact_notes_input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
            }
        }
    }

    pub(crate) fn start_pim_reminder_watcher(&mut self, cx: &mut Context<Self>) {
        let vault = self.vault.clone();
        cx.spawn(async move |_this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(30))
                    .await;
                let v = vault.clone();
                let _ = cx
                    .background_executor()
                    .spawn(async move {
                        let _ = v.flush_due_pim_reminders(now_epoch_ms());
                    })
                    .await;
            }
        })
        .detach();
    }

    pub(crate) fn switch_to_pim_tab(&mut self, tab: ActiveTab, cx: &mut Context<Self>) {
        match tab {
            ActiveTab::Calendar => self.refresh_calendar_events(),
            ActiveTab::Tasks => self.refresh_tasks(),
            ActiveTab::Contacts => self.refresh_contacts(),
            _ => {}
        }
        self.active_tab = tab;
        self.schedule_idle_reclaim(cx);
        cx.notify();
    }

    pub(crate) fn open_source_message_from_pim(
        &mut self,
        message_id: &str,
        cx: &mut Context<Self>,
    ) {
        self.active_tab = ActiveTab::Inbox;
        if self.messages.iter().any(|m| m.id == message_id) {
            self.select_message_by_id(message_id, cx);
            return;
        }
        if let Ok(Some(found)) = self.vault.get_message_by_id(message_id) {
            self.active_account_id = Some(found.account_id);
            self.active_folder_id = found.folder_id;
            self.server_matched_uids = None;
            self.reload_messages_from_vault(cx);
            self.select_message_by_id(message_id, cx);
            return;
        }
        self.status_note = tr(
            self.settings.language,
            "Source email is no longer present in local vault.",
            "原邮件已不在本地加密库中。",
        )
        .to_owned();
        cx.notify();
    }

    pub(crate) fn save_calendar_event_from_inputs(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let tz = self.pim.tz_offset_secs;
        let title = self.pim.cal_title_input.read(cx).value().trim().to_owned();
        if title.is_empty() {
            self.pim.cal_note = Some((
                BadgeTone::Warning,
                tr(lang, "Event title is required.", "请输入日程标题。").to_owned(),
            ));
            cx.notify();
            return;
        }
        let date_str = self.pim.cal_date_input.read(cx).value().trim().to_owned();
        let Some((y, m, d)) = parse_ymd(&date_str) else {
            self.pim.cal_note = Some((
                BadgeTone::Warning,
                tr(
                    lang,
                    "Invalid date format. Use YYYY-MM-DD.",
                    "日期格式无效，请使用 YYYY-MM-DD。",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        };
        let (start_ms, end_ms) = if self.pim.cal_all_day {
            (
                ymd_hms_to_epoch_ms(y, m, d, 0, 0, 0, tz),
                ymd_hms_to_epoch_ms(y, m, d, 23, 59, 59, tz),
            )
        } else {
            let s_raw = self.pim.cal_start_input.read(cx).value().trim().to_owned();
            let e_raw = self.pim.cal_end_input.read(cx).value().trim().to_owned();
            let (sh, sm) = if s_raw.is_empty() {
                (9, 0)
            } else if let Some(v) = parse_hm(&s_raw) {
                v
            } else {
                self.pim.cal_note = Some((
                    BadgeTone::Warning,
                    tr(
                        lang,
                        "Invalid start time. Use HH:MM.",
                        "开始时间格式无效，请使用 HH:MM。",
                    )
                    .to_owned(),
                ));
                cx.notify();
                return;
            };
            let (eh, em) = if e_raw.is_empty() {
                ((sh + 1).min(23), sm)
            } else if let Some(v) = parse_hm(&e_raw) {
                v
            } else {
                self.pim.cal_note = Some((
                    BadgeTone::Warning,
                    tr(
                        lang,
                        "Invalid end time. Use HH:MM.",
                        "结束时间格式无效，请使用 HH:MM。",
                    )
                    .to_owned(),
                ));
                cx.notify();
                return;
            };
            let sm_epoch = ymd_hms_to_epoch_ms(y, m, d, sh, sm, 0, tz);
            let mut em_epoch = ymd_hms_to_epoch_ms(y, m, d, eh, em, 0, tz);
            if em_epoch < sm_epoch {
                em_epoch = sm_epoch.saturating_add(3_600_000);
            }
            (sm_epoch, em_epoch)
        };
        let rem_raw = self.pim.cal_rem_input.read(cx).value().trim().to_owned();
        let reminder_minutes = if rem_raw.is_empty() {
            None
        } else {
            match rem_raw.parse::<u32>() {
                Ok(v) if v <= 10_080 => Some(v),
                _ => {
                    self.pim.cal_note = Some((
                        BadgeTone::Warning,
                        tr(
                            lang,
                            "Reminder must be 0..10080 minutes.",
                            "提醒分钟数需在 0–10080 之间。",
                        )
                        .to_owned(),
                    ));
                    cx.notify();
                    return;
                }
            }
        };
        let location = self.pim.cal_loc_input.read(cx).value().trim().to_owned();
        let description = self.pim.cal_desc_input.read(cx).value().trim().to_owned();
        let now = now_epoch_ms();
        let existing_created = self
            .pim
            .cal_editing_id
            .as_deref()
            .and_then(|id| self.pim.cal_events.iter().find(|e| e.id == id))
            .map(|e| e.created_at_ms)
            .unwrap_or(now);

        let ev = CalendarEventRecord {
            id: self.pim.cal_editing_id.clone().unwrap_or_default(),
            account_id: self.active_account_id.clone(),
            title,
            location,
            description,
            start_epoch_ms: start_ms,
            end_epoch_ms: end_ms,
            all_day: self.pim.cal_all_day,
            color_index: self.pim.cal_color_index,
            recurrence: self.pim.cal_recurrence,
            reminder_minutes,
            reminder_fired_at_ms: None,
            source_message_id: self.pim.cal_source_message_id.clone(),
            ics_uid: self.pim.cal_ics_uid.clone(),
            created_at_ms: existing_created,
            updated_at_ms: now,
        };
        match self.vault.save_calendar_event(ev) {
            Ok(saved) => {
                self.pim.cal_year = y;
                self.pim.cal_month = m;
                self.pim.cal_selected_date = date_str;
                self.pim.cal_editing_id = Some(saved.id);
                self.pim.cal_ics_uid = saved.ics_uid;
                self.refresh_calendar_events();
                self.pim.cal_note = Some((
                    BadgeTone::Success,
                    tr(lang, "Event saved to encrypted vault.", "日程已加密保存。").to_owned(),
                ));
            }
            Err(err) => {
                self.pim.cal_note = Some((BadgeTone::Danger, err));
            }
        }
        cx.notify();
    }

    pub(crate) fn save_task_from_inputs(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let tz = self.pim.tz_offset_secs;
        let title = self.pim.task_title_input.read(cx).value().trim().to_owned();
        if title.is_empty() {
            self.pim.task_note = Some((
                BadgeTone::Warning,
                tr(lang, "Task title is required.", "请输入任务标题。").to_owned(),
            ));
            cx.notify();
            return;
        }
        let due_raw = self.pim.task_due_input.read(cx).value().trim().to_owned();
        let due_epoch_ms = if due_raw.is_empty() {
            None
        } else if let Some((y, m, d)) = parse_ymd(&due_raw) {
            Some(ymd_hms_to_epoch_ms(y, m, d, 23, 59, 0, tz))
        } else {
            self.pim.task_note = Some((
                BadgeTone::Warning,
                tr(
                    lang,
                    "Invalid due date. Use YYYY-MM-DD.",
                    "截止日期格式无效，请使用 YYYY-MM-DD。",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        };
        let rem_raw = self.pim.task_rem_input.read(cx).value().trim().to_owned();
        let reminder_epoch_ms = if rem_raw.is_empty() {
            None
        } else {
            let mut parts = rem_raw.split_whitespace();
            let d_part = parts.next().unwrap_or("");
            let t_part = parts.next().unwrap_or("09:00");
            if let Some(ms) = parse_local_date_time_offset(d_part, t_part, tz) {
                Some(ms)
            } else {
                self.pim.task_note = Some((
                    BadgeTone::Warning,
                    tr(
                        lang,
                        "Invalid reminder. Use YYYY-MM-DD HH:MM.",
                        "提醒格式无效，请使用 YYYY-MM-DD HH:MM。",
                    )
                    .to_owned(),
                ));
                cx.notify();
                return;
            }
        };
        let notes = self.pim.task_notes_input.read(cx).value().trim().to_owned();
        let now = now_epoch_ms();
        let existing_created = self
            .pim
            .task_editing_id
            .as_deref()
            .and_then(|id| self.pim.tasks.iter().find(|t| t.id == id))
            .map(|t| t.created_at_ms)
            .unwrap_or(now);
        let task = TaskRecord {
            id: self.pim.task_editing_id.clone().unwrap_or_default(),
            account_id: self.active_account_id.clone(),
            title,
            notes,
            status: self.pim.task_status,
            priority: self.pim.task_priority,
            due_epoch_ms,
            reminder_epoch_ms,
            reminder_fired_at_ms: None,
            tags_json: "[]".to_owned(),
            source_message_id: self.pim.task_source_message_id.clone(),
            created_at_ms: existing_created,
            updated_at_ms: now,
        };
        match self.vault.save_task(task) {
            Ok(saved) => {
                self.pim.task_editing_id = Some(saved.id);
                self.refresh_tasks();
                self.pim.task_note = Some((
                    BadgeTone::Success,
                    tr(lang, "Task saved to encrypted vault.", "任务已加密保存。").to_owned(),
                ));
            }
            Err(err) => {
                self.pim.task_note = Some((BadgeTone::Danger, err));
            }
        }
        cx.notify();
    }

    pub(crate) fn save_contact_from_inputs(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let display_name = self.pim.contact_name_input.read(cx).value().trim().to_owned();
        let email = self.pim.contact_email_input.read(cx).value().trim().to_owned();
        if display_name.is_empty() && email.is_empty() {
            self.pim.contact_note = Some((
                BadgeTone::Warning,
                tr(
                    lang,
                    "Name or email address is required.",
                    "请至少填写姓名或邮箱。",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        }
        let now = now_epoch_ms();
        let existing_created = self
            .pim
            .contact_editing_id
            .as_deref()
            .and_then(|id| self.pim.contacts.iter().find(|c| c.id == id))
            .map(|c| c.created_at_ms)
            .unwrap_or(now);
        let rec = ContactRecord {
            id: self.pim.contact_editing_id.clone().unwrap_or_default(),
            display_name,
            email,
            phone: self.pim.contact_phone_input.read(cx).value().trim().to_owned(),
            organization: self.pim.contact_org_input.read(cx).value().trim().to_owned(),
            group_name: self.pim.contact_group_input.read(cx).value().trim().to_owned(),
            notes: self.pim.contact_notes_input.read(cx).value().trim().to_owned(),
            local_avatar_path: self.pim.contact_local_avatar_path.clone(),
            starred: self.pim.contact_starred,
            created_at_ms: existing_created,
            updated_at_ms: now,
        };
        match self.vault.save_contact(rec) {
            Ok(saved) => {
                self.pim.contact_editing_id = Some(saved.id);
                self.refresh_contacts();
                self.pim.contact_note = Some((
                    BadgeTone::Success,
                    tr(lang, "Contact saved to encrypted vault.", "联系人已加密保存。")
                        .to_owned(),
                ));
            }
            Err(err) => {
                self.pim.contact_note = Some((BadgeTone::Danger, err));
            }
        }
        cx.notify();
    }

    pub(crate) fn prompt_import_ics(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr(lang, "Select .ics calendar file", "选择 .ics 日历文件").into()),
        });
        cx.spawn(async move |this, cx| {
            let path = match rx.await {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => paths.remove(0),
                _ => return,
            };
            let _ = this.update(cx, |shell, cx| {
                match shell.vault.import_ics_from_path(&path, shell.pim.tz_offset_secs) {
                    Ok(count) => {
                        shell.refresh_calendar_events();
                        shell.pim.cal_note = Some((
                            BadgeTone::Success,
                            if shell.settings.language.is_zh() {
                                format!("已导入 {count} 个日程。")
                            } else {
                                format!("Imported {count} calendar event(s).")
                            },
                        ));
                    }
                    Err(e) => shell.pim.cal_note = Some((BadgeTone::Danger, e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn prompt_export_ics(&mut self, cx: &mut Context<Self>) {
        match self.vault.export_calendar_ics() {
            Ok(ics) => {
                self.prompt_save_bytes(
                    "tmail-calendar.ics".to_owned(),
                    ics.into_bytes(),
                    ".ics",
                    cx,
                );
            }
            Err(e) => {
                self.pim.cal_note = Some((BadgeTone::Danger, e));
                cx.notify();
            }
        }
    }

    pub(crate) fn prompt_import_vcf(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr(lang, "Select .vcf vCard file", "选择 .vcf 联系人文件").into()),
        });
        cx.spawn(async move |this, cx| {
            let path = match rx.await {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => paths.remove(0),
                _ => return,
            };
            let _ = this.update(cx, |shell, cx| {
                match shell.vault.import_vcf_from_path(&path) {
                    Ok(count) => {
                        shell.refresh_contacts();
                        shell.pim.contact_note = Some((
                            BadgeTone::Success,
                            if shell.settings.language.is_zh() {
                                format!("已导入 {count} 位联系人。")
                            } else {
                                format!("Imported {count} contact(s).")
                            },
                        ));
                    }
                    Err(e) => shell.pim.contact_note = Some((BadgeTone::Danger, e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn prompt_export_vcf(&mut self, cx: &mut Context<Self>) {
        match self.vault.export_contacts_vcf() {
            Ok(vcf) => {
                self.prompt_save_bytes(
                    "tmail-contacts.vcf".to_owned(),
                    vcf.into_bytes(),
                    ".vcf",
                    cx,
                );
            }
            Err(e) => {
                self.pim.contact_note = Some((BadgeTone::Danger, e));
                cx.notify();
            }
        }
    }

    pub(crate) fn batch_compose_to_selected_contacts(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let all_contacts = self
            .vault
            .list_contacts("", false)
            .unwrap_or_else(|_| self.pim.contacts.clone());
        let mut seen = HashSet::new();
        let mut recipients = Vec::new();
        for c in all_contacts {
            if !self.pim.contact_selected_ids.contains(&c.id) {
                continue;
            }
            let email = c.email.trim().to_owned();
            if email.is_empty() {
                continue;
            }
            if seen.insert(email.to_ascii_lowercase()) {
                recipients.push(email);
            }
        }
        if recipients.is_empty() {
            self.pim.contact_note = Some((
                BadgeTone::Warning,
                tr(
                    lang,
                    "Selected contacts have no email addresses.",
                    "所选联系人没有可发送的电子邮箱。",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        }
        let to_joined = recipients.join(", ");
        self.compose_to_contact_email(&to_joined, cx);
    }

    pub(crate) fn prompt_export_selected_vcf(&mut self, cx: &mut Context<Self>) {
        if self.pim.contact_selected_ids.is_empty() {
            return;
        }
        match self
            .vault
            .export_contacts_vcf_by_ids(&self.pim.contact_selected_ids)
        {
            Ok(vcf) => {
                self.prompt_save_bytes(
                    "tmail-contacts-selected.vcf".to_owned(),
                    vcf.into_bytes(),
                    ".vcf",
                    cx,
                );
            }
            Err(e) => {
                self.pim.contact_note = Some((BadgeTone::Danger, e));
                cx.notify();
            }
        }
    }

    pub(crate) fn confirm_batch_delete_contacts(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let ids: Vec<String> = self.pim.contact_selected_ids.iter().cloned().collect();
        self.pim.contact_pending_batch_delete = false;
        if ids.is_empty() {
            cx.notify();
            return;
        }
        match self.vault.delete_contacts_batch(&ids) {
            Ok(deleted) => {
                if self
                    .pim
                    .contact_editing_id
                    .as_deref()
                    .is_some_and(|eid| self.pim.contact_selected_ids.contains(eid))
                {
                    self.pim.contact_editing_id = None;
                    self.pim.contact_local_avatar_path = None;
                    self.pim.contact_pending_sync = true;
                }
                self.pim.contact_selected_ids.clear();
                self.refresh_contacts();
                self.pim.contact_note = Some((
                    BadgeTone::Info,
                    if lang.is_zh() {
                        format!("已批量删除 {deleted} 位联系人。")
                    } else {
                        format!("Deleted {deleted} contact(s).")
                    },
                ));
            }
            Err(e) => {
                self.pim.contact_note = Some((BadgeTone::Danger, e));
            }
        }
        cx.notify();
    }

    pub(crate) fn prompt_pick_contact_avatar(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                tr(
                    lang,
                    "Select local image avatar (PNG/JPG/WebP, max 2 MiB)",
                    "选择本地头像图片（PNG/JPG/WebP，最大 2 MiB）",
                )
                .into(),
            ),
        });
        cx.spawn(async move |this, cx| {
            let path = match rx.await {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => paths.remove(0),
                _ => return,
            };
            let _ = this.update(cx, |shell, cx| {
                let lang = shell.settings.language;
                let meta = match std::fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) => {
                        shell.pim.contact_note = Some((BadgeTone::Danger, e.to_string()));
                        cx.notify();
                        return;
                    }
                };
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    shell.pim.contact_note = Some((
                        BadgeTone::Warning,
                        tr(lang, "Refusing symlink or non-regular file.", "拒绝符号链接或非常规文件。")
                            .to_owned(),
                    ));
                    cx.notify();
                    return;
                }
                if meta.len() > MAX_LOCAL_AVATAR_BYTES {
                    shell.pim.contact_note = Some((
                        BadgeTone::Warning,
                        tr(lang, "Avatar exceeds 2 MiB limit.", "头像文件超过 2 MiB 限制。")
                            .to_owned(),
                    ));
                    cx.notify();
                    return;
                }
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .unwrap_or_default();
                if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
                    shell.pim.contact_note = Some((
                        BadgeTone::Warning,
                        tr(
                            lang,
                            "Supported local avatar formats: PNG, JPG, WebP.",
                            "支持的本地头像格式：PNG、JPG、WebP。",
                        )
                        .to_owned(),
                    ));
                    cx.notify();
                    return;
                }
                shell.pim.contact_local_avatar_path = Some(path.display().to_string());
                shell.pim.contact_note = Some((
                    BadgeTone::Info,
                    tr(
                        lang,
                        "Local avatar attached. Click Save Contact to persist.",
                        "已选择本地头像，点击「保存联系人」生效。",
                    )
                    .to_owned(),
                ));
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn compose_to_contact_email(
        &mut self,
        email: &str,
        cx: &mut Context<Self>,
    ) {
        self.open_new_composer_no_win(cx);
        if let Some(c) = self.composer.as_mut() {
            c.to_input = email.trim().to_owned();
        }
        self.pending_sync_compose_inputs = true;
        cx.notify();
    }

    pub(crate) fn create_task_from_current_message(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let lang = self.settings.language;
        match self.vault.create_task_from_message(&msg.id) {
            Ok(task) => {
                self.pim.task_editing_id = Some(task.id);
                self.pim.task_status = task.status;
                self.pim.task_priority = task.priority;
                self.pim.task_source_message_id = task.source_message_id;
                self.pim.task_filter = TaskFilter::AllOpen;
                self.refresh_tasks();
                self.pim.task_pending_sync = true;
                self.pim.task_note = Some((
                    BadgeTone::Success,
                    tr(lang, "Created task from email.", "已从邮件创建待办任务。").to_owned(),
                ));
                self.active_tab = ActiveTab::Tasks;
            }
            Err(e) => {
                self.status_note = e;
            }
        }
        cx.notify();
    }

    pub(crate) fn create_event_from_current_message(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let lang = self.settings.language;
        match self.vault.create_event_from_message(&msg.id) {
            Ok(ev) => {
                let (y, m, d, _, _, _) =
                    epoch_ms_to_ymd_hms_offset(ev.start_epoch_ms, self.pim.tz_offset_secs);
                self.pim.cal_year = y;
                self.pim.cal_month = m;
                self.pim.cal_selected_date = format!("{y:04}-{m:02}-{d:02}");
                self.pim.cal_editing_id = Some(ev.id);
                self.pim.cal_all_day = ev.all_day;
                self.pim.cal_recurrence = ev.recurrence;
                self.pim.cal_color_index = ev.color_index;
                self.pim.cal_source_message_id = ev.source_message_id;
                self.pim.cal_ics_uid = ev.ics_uid;
                self.refresh_calendar_events();
                self.pim.cal_pending_sync = true;
                self.pim.cal_note = Some((
                    BadgeTone::Success,
                    tr(lang, "Created event from email.", "已从邮件创建日程。").to_owned(),
                ));
                self.active_tab = ActiveTab::Calendar;
            }
            Err(e) => {
                self.status_note = e;
            }
        }
        cx.notify();
    }

    pub(crate) fn save_sender_from_current_message(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let lang = self.settings.language;
        match self.vault.add_contact_from_message(&msg.id) {
            Ok(cnt) => {
                self.pim.contact_editing_id = Some(cnt.id);
                self.pim.contact_starred = cnt.starred;
                self.pim.contact_local_avatar_path = cnt.local_avatar_path;
                self.refresh_contacts();
                self.pim.contact_pending_sync = true;
                self.pim.contact_note = Some((
                    BadgeTone::Success,
                    tr(lang, "Saved sender to local contacts.", "已将发件人保存到本地联系人。")
                        .to_owned(),
                ));
                self.status_note = if lang.is_zh() {
                    format!("已保存联系人：{}", cnt.email)
                } else {
                    format!("Saved contact: {}", cnt.email)
                };
            }
            Err(e) => {
                self.status_note = e;
            }
        }
        cx.notify();
    }

    pub(crate) fn import_ics_attachment_action(
        &mut self,
        message_id: &str,
        part_id: &str,
        cx: &mut Context<Self>,
    ) {
        let attachment_id = format!("{message_id}-{part_id}");
        let is_scanning = self.scanning_attachments.contains(&attachment_id);
        let meta = self
            .active_attachments
            .iter()
            .find(|a| a.part_id == part_id)
            .cloned();
        let scan_state = meta
            .as_ref()
            .map(|m| m.scan_state)
            .unwrap_or(mail_core::ScanState::Unscanned);
        if is_scanning || scan_state != mail_core::ScanState::EngineVerifiedNoDetection {
            self.pending_save_confirm = Some(super::PendingSaveConfirmation {
                attachment_id,
                message_id: message_id.to_owned(),
                part_id: part_id.to_owned(),
                filename: meta
                    .map(|m| m.filename)
                    .unwrap_or_else(|| "calendar.ics".to_owned()),
                bytes: Vec::new(),
                scan_state,
                is_scanning,
                action_kind: super::PendingAttachmentActionKind::ImportIcs,
            });
            cx.notify();
            return;
        }
        self.execute_import_ics_attachment_now(message_id, part_id, cx);
    }

    pub(crate) fn execute_import_ics_attachment_now(
        &mut self,
        message_id: &str,
        part_id: &str,
        cx: &mut Context<Self>,
    ) {
        let lang = self.settings.language;
        match self
            .vault
            .import_ics_attachment(message_id, part_id, self.pim.tz_offset_secs)
        {
            Ok(count) => {
                self.refresh_calendar_events();
                self.status_note = if lang.is_zh() {
                    format!("已从附件导入 {count} 个日程到本地日历。")
                } else {
                    format!("Imported {count} calendar event(s) from attachment.")
                };
            }
            Err(e) => {
                self.status_note = if lang.is_zh() {
                    format!("导入 .ics 附件失败：{e}")
                } else {
                    format!("Failed to import .ics attachment: {e}")
                };
            }
        }
        cx.notify();
    }

    pub(crate) fn import_vcf_attachment_action(
        &mut self,
        message_id: &str,
        part_id: &str,
        cx: &mut Context<Self>,
    ) {
        let attachment_id = format!("{message_id}-{part_id}");
        let is_scanning = self.scanning_attachments.contains(&attachment_id);
        let meta = self
            .active_attachments
            .iter()
            .find(|a| a.part_id == part_id)
            .cloned();
        let scan_state = meta
            .as_ref()
            .map(|m| m.scan_state)
            .unwrap_or(mail_core::ScanState::Unscanned);
        if is_scanning || scan_state != mail_core::ScanState::EngineVerifiedNoDetection {
            self.pending_save_confirm = Some(super::PendingSaveConfirmation {
                attachment_id,
                message_id: message_id.to_owned(),
                part_id: part_id.to_owned(),
                filename: meta
                    .map(|m| m.filename)
                    .unwrap_or_else(|| "contacts.vcf".to_owned()),
                bytes: Vec::new(),
                scan_state,
                is_scanning,
                action_kind: super::PendingAttachmentActionKind::ImportVcf,
            });
            cx.notify();
            return;
        }
        self.execute_import_vcf_attachment_now(message_id, part_id, cx);
    }

    pub(crate) fn execute_import_vcf_attachment_now(
        &mut self,
        message_id: &str,
        part_id: &str,
        cx: &mut Context<Self>,
    ) {
        let lang = self.settings.language;
        match self.vault.import_vcf_attachment(message_id, part_id) {
            Ok(count) => {
                self.refresh_contacts();
                self.status_note = if lang.is_zh() {
                    format!("已从附件导入 {count} 位联系人到本地通讯录。")
                } else {
                    format!("Imported {count} contact(s) from attachment.")
                };
            }
            Err(e) => {
                self.status_note = if lang.is_zh() {
                    format!("导入 .vcf 附件失败：{e}")
                } else {
                    format!("Failed to import .vcf attachment: {e}")
                };
            }
        }
        cx.notify();
    }

    pub(crate) fn render_calendar_tab(&self, p: &crate::theme::TmailPalette, cx: &mut Context<Self>) -> AnyElement {
        let params = CalendarViewParams {
            lang: self.settings.language,
            tz_offset_secs: self.pim.tz_offset_secs,
            today_ymd: self.pim.today_ymd,
            year: self.pim.cal_year,
            month: self.pim.cal_month,
            picker_open: self.pim.cal_picker_open,
            picker_year: self.pim.cal_picker_year,
            selected_date: &self.pim.cal_selected_date,
            events: &self.pim.cal_events,
            editing_id: self.pim.cal_editing_id.as_deref(),
            all_day: self.pim.cal_all_day,
            recurrence: self.pim.cal_recurrence,
            color_index: self.pim.cal_color_index,
            source_message_id: self.pim.cal_source_message_id.as_deref(),
            note: self.pim.cal_note.as_ref(),
            title_input: &self.pim.cal_title_input,
            date_input: &self.pim.cal_date_input,
            start_time_input: &self.pim.cal_start_input,
            end_time_input: &self.pim.cal_end_input,
            location_input: &self.pim.cal_loc_input,
            desc_input: &self.pim.cal_desc_input,
            reminder_input: &self.pim.cal_rem_input,
            scroll_handle: &self.pim.cal_scroll_handle,
        };
        render_calendar_view(
            params,
            p,
            |this, delta, cx| {
                let (ny, nm) = add_months(this.pim.cal_year, this.pim.cal_month, delta);
                this.pim.cal_year = ny;
                this.pim.cal_month = nm;
                this.pim.cal_picker_year = ny;
                this.refresh_calendar_events();
                cx.notify();
            },
            |this, cx| {
                let (ty, tm, td) = this.pim.today_ymd;
                this.pim.cal_year = ty;
                this.pim.cal_month = tm;
                this.pim.cal_picker_year = ty;
                this.pim.cal_picker_open = false;
                this.pim.cal_selected_date = format!("{ty:04}-{tm:02}-{td:02}");
                this.refresh_calendar_events();
                cx.notify();
            },
            |this, cx| {
                this.pim.cal_picker_open = !this.pim.cal_picker_open;
                if this.pim.cal_picker_open {
                    this.pim.cal_picker_year = this.pim.cal_year;
                }
                cx.notify();
            },
            |this, delta_years, cx| {
                this.pim.cal_picker_year =
                    this.pim.cal_picker_year.saturating_add(delta_years).clamp(1970, 2100);
                cx.notify();
            },
            |this, year, month, cx| {
                this.pim.cal_year = year.clamp(1970, 2100);
                this.pim.cal_month = month.clamp(1, 12);
                this.pim.cal_picker_year = this.pim.cal_year;
                this.pim.cal_picker_open = false;
                this.refresh_calendar_events();
                cx.notify();
            },
            |this, date_key, cx| {
                this.pim.cal_selected_date = date_key;
                if this.pim.cal_editing_id.is_none() {
                    this.pim.cal_pending_sync = true;
                }
                cx.notify();
            },
            |this, cx| {
                this.pim.cal_editing_id = None;
                this.pim.cal_all_day = false;
                this.pim.cal_recurrence = RecurrenceKind::None;
                this.pim.cal_color_index = 0;
                this.pim.cal_source_message_id = None;
                this.pim.cal_ics_uid = None;
                this.pim.cal_note = None;
                this.pim.cal_pending_sync = true;
                cx.notify();
            },
            |this, ev_id, cx| {
                if let Some(ev) = this.pim.cal_events.iter().find(|e| e.id == ev_id).cloned() {
                    this.pim.cal_editing_id = Some(ev.id);
                    this.pim.cal_all_day = ev.all_day;
                    this.pim.cal_recurrence = ev.recurrence;
                    this.pim.cal_color_index = ev.color_index;
                    this.pim.cal_source_message_id = ev.source_message_id;
                    this.pim.cal_ics_uid = ev.ics_uid;
                    this.pim.cal_note = None;
                    this.pim.cal_pending_sync = true;
                }
                cx.notify();
            },
            |this, cx| {
                this.pim.cal_all_day = !this.pim.cal_all_day;
                cx.notify();
            },
            |this, rec, cx| {
                this.pim.cal_recurrence = rec;
                cx.notify();
            },
            |this, color_idx, cx| {
                this.pim.cal_color_index = color_idx;
                cx.notify();
            },
            |this, cx| this.save_calendar_event_from_inputs(cx),
            |this, del_id, cx| {
                if let Ok(true) = this.vault.delete_calendar_event(&del_id) {
                    this.pim.cal_editing_id = None;
                    this.pim.cal_source_message_id = None;
                    this.pim.cal_ics_uid = None;
                    this.pim.cal_pending_sync = true;
                    this.refresh_calendar_events();
                    this.pim.cal_note = Some((
                        BadgeTone::Info,
                        tr(this.settings.language, "Event deleted.", "日程已删除。").to_owned(),
                    ));
                }
                cx.notify();
            },
            |this, cx| this.prompt_import_ics(cx),
            |this, cx| this.prompt_export_ics(cx),
            |this, mid, cx| this.open_source_message_from_pim(&mid, cx),
            cx,
        )
    }

    pub(crate) fn render_tasks_tab(&self, p: &crate::theme::TmailPalette, cx: &mut Context<Self>) -> AnyElement {
        let params = TasksViewParams {
            lang: self.settings.language,
            tz_offset_secs: self.pim.tz_offset_secs,
            now_ms: now_epoch_ms(),
            filter: self.pim.task_filter,
            filter_counts: self.pim.task_filter_counts,
            tasks: &self.pim.tasks,
            editing_id: self.pim.task_editing_id.as_deref(),
            status: self.pim.task_status,
            priority: self.pim.task_priority,
            source_message_id: self.pim.task_source_message_id.as_deref(),
            note: self.pim.task_note.as_ref(),
            title_input: &self.pim.task_title_input,
            due_date_input: &self.pim.task_due_input,
            reminder_time_input: &self.pim.task_rem_input,
            notes_input: &self.pim.task_notes_input,
            list_scroll_handle: &self.pim.task_scroll_handle,
            inspector_scroll_handle: &self.pim.task_editor_scroll_handle,
        };
        render_tasks_view(
            params,
            p,
            |this, flt, cx| {
                this.pim.task_filter = flt;
                this.refresh_tasks();
                cx.notify();
            },
            |this, cx| {
                this.pim.task_editing_id = None;
                this.pim.task_status = TaskStatus::Todo;
                this.pim.task_priority = TaskPriority::Medium;
                this.pim.task_source_message_id = None;
                this.pim.task_note = None;
                this.pim.task_pending_sync = true;
                cx.notify();
            },
            |this, tid, cx| {
                if let Some(t) = this.pim.tasks.iter().find(|x| x.id == tid).cloned() {
                    this.pim.task_editing_id = Some(t.id);
                    this.pim.task_status = t.status;
                    this.pim.task_priority = t.priority;
                    this.pim.task_source_message_id = t.source_message_id;
                    this.pim.task_note = None;
                    this.pim.task_pending_sync = true;
                }
                cx.notify();
            },
            |this, tid, cx| {
                if let Ok(Some(next_st)) = this.vault.toggle_task_done(&tid) {
                    if this.pim.task_editing_id.as_deref() == Some(tid.as_str()) {
                        this.pim.task_status = next_st;
                    }
                    this.refresh_tasks();
                }
                cx.notify();
            },
            |this, st, cx| {
                this.pim.task_status = st;
                cx.notify();
            },
            |this, pr, cx| {
                this.pim.task_priority = pr;
                cx.notify();
            },
            |this, cx| this.save_task_from_inputs(cx),
            |this, del_id, cx| {
                if let Ok(true) = this.vault.delete_task(&del_id) {
                    this.pim.task_editing_id = None;
                    this.pim.task_source_message_id = None;
                    this.pim.task_pending_sync = true;
                    this.refresh_tasks();
                    this.pim.task_note = Some((
                        BadgeTone::Info,
                        tr(this.settings.language, "Task deleted.", "任务已删除。").to_owned(),
                    ));
                }
                cx.notify();
            },
            |this, mid, cx| this.open_source_message_from_pim(&mid, cx),
            cx,
        )
    }

    pub(crate) fn render_contacts_tab(&self, p: &crate::theme::TmailPalette, cx: &mut Context<Self>) -> AnyElement {
        let lang = self.settings.language;
        let cur_email = self.pim.contact_email_input.read(cx).value().trim().to_owned();
        let (key_status_note, key_has_any) = if cur_email.is_empty() {
            (None, false)
        } else {
            let has_pgp = self
                .pgp_keys
                .iter()
                .any(|k| k.email.eq_ignore_ascii_case(&cur_email));
            let has_smime = self
                .smime_certs
                .iter()
                .any(|c| c.email.eq_ignore_ascii_case(&cur_email));
            let text = match (has_pgp, has_smime) {
                (true, true) => tr(lang, "Keys: PGP + S/MIME installed", "加密密钥：已安装 PGP + S/MIME"),
                (true, false) => tr(lang, "Keys: OpenPGP key installed", "加密密钥：已安装 OpenPGP 公钥"),
                (false, true) => tr(lang, "Keys: S/MIME cert installed", "加密密钥：已安装 S/MIME 证书"),
                (false, false) => tr(lang, "Keys: None stored locally", "加密密钥：本地暂无密钥"),
            };
            (Some(text), has_pgp || has_smime)
        };
        let params = ContactsViewParams {
            lang,
            starred_only: self.pim.contact_starred_only,
            contacts: &self.pim.contacts,
            selected_ids: &self.pim.contact_selected_ids,
            pending_batch_delete: self.pim.contact_pending_batch_delete,
            editing_id: self.pim.contact_editing_id.as_deref(),
            starred: self.pim.contact_starred,
            local_avatar_path: self.pim.contact_local_avatar_path.as_deref(),
            key_status_note,
            key_has_any,
            note: self.pim.contact_note.as_ref(),
            search_input: &self.pim.contact_search_input,
            name_input: &self.pim.contact_name_input,
            email_input: &self.pim.contact_email_input,
            phone_input: &self.pim.contact_phone_input,
            org_input: &self.pim.contact_org_input,
            group_input: &self.pim.contact_group_input,
            notes_input: &self.pim.contact_notes_input,
            list_scroll_handle: &self.pim.contact_scroll_handle,
            inspector_scroll_handle: &self.pim.contact_editor_scroll_handle,
        };
        render_contacts_view(
            params,
            p,
            |this, starred_only, cx| {
                if this.pim.contact_starred_only != starred_only {
                    this.pim.contact_starred_only = starred_only;
                    this.refresh_contacts();
                    cx.notify();
                }
            },
            |this, cx| {
                this.pim.contact_editing_id = None;
                this.pim.contact_starred = false;
                this.pim.contact_local_avatar_path = None;
                this.pim.contact_note = None;
                this.pim.contact_pending_sync = true;
                cx.notify();
            },
            |this, cid, cx| {
                if let Some(c) = this.pim.contacts.iter().find(|x| x.id == cid).cloned() {
                    this.pim.contact_editing_id = Some(c.id);
                    this.pim.contact_starred = c.starred;
                    this.pim.contact_local_avatar_path = c.local_avatar_path;
                    this.pim.contact_note = None;
                    this.pim.contact_pending_sync = true;
                }
                cx.notify();
            },
            |this, cid, cx| {
                if !this.pim.contact_selected_ids.remove(&cid) {
                    this.pim.contact_selected_ids.insert(cid);
                }
                this.pim.contact_pending_batch_delete = false;
                cx.notify();
            },
            |this, cx| {
                for c in &this.pim.contacts {
                    this.pim.contact_selected_ids.insert(c.id.clone());
                }
                this.pim.contact_pending_batch_delete = false;
                cx.notify();
            },
            |this, cx| {
                this.pim.contact_selected_ids.clear();
                this.pim.contact_pending_batch_delete = false;
                cx.notify();
            },
            |this, cx| this.batch_compose_to_selected_contacts(cx),
            |this, cx| this.prompt_export_selected_vcf(cx),
            |this, cx| {
                if !this.pim.contact_selected_ids.is_empty() {
                    this.pim.contact_pending_batch_delete = true;
                }
                cx.notify();
            },
            |this, cx| this.confirm_batch_delete_contacts(cx),
            |this, cx| {
                this.pim.contact_pending_batch_delete = false;
                cx.notify();
            },
            |this, cx| {
                this.pim.contact_starred = !this.pim.contact_starred;
                cx.notify();
            },
            |this, cx| this.prompt_pick_contact_avatar(cx),
            |this, cx| {
                this.pim.contact_local_avatar_path = None;
                cx.notify();
            },
            |this, cx| this.save_contact_from_inputs(cx),
            |this, del_id, cx| {
                if let Ok(true) = this.vault.delete_contact(&del_id) {
                    this.pim.contact_selected_ids.remove(&del_id);
                    if this.pim.contact_selected_ids.is_empty() {
                        this.pim.contact_pending_batch_delete = false;
                    }
                    this.pim.contact_editing_id = None;
                    this.pim.contact_local_avatar_path = None;
                    this.pim.contact_pending_sync = true;
                    this.refresh_contacts();
                    this.pim.contact_note = Some((
                        BadgeTone::Info,
                        tr(this.settings.language, "Contact deleted.", "联系人已删除。").to_owned(),
                    ));
                }
                cx.notify();
            },
            |this, email, cx| this.compose_to_contact_email(&email, cx),
            |this, cx| this.prompt_import_vcf(cx),
            |this, cx| this.prompt_export_vcf(cx),
            |this, cx| {
                match this.vault.seed_contacts_from_senders(500) {
                    Ok(added) => {
                        this.refresh_contacts();
                        this.pim.contact_note = Some((
                            BadgeTone::Success,
                            if this.settings.language.is_zh() {
                                format!("已从历史邮件导入 {added} 位发件人。")
                            } else {
                                format!("Imported {added} sender(s) from cached emails.")
                            },
                        ));
                    }
                    Err(e) => this.pim.contact_note = Some((BadgeTone::Danger, e)),
                }
                cx.notify();
            },
            cx,
        )
    }
}
