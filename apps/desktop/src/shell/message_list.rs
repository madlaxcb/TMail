use super::{DragMessageBadge, DraggedMessages, FocusRegion, QuickFilter, TmailShell, record_to_row};
use crate::gallery::{MessageRowDecor, render_message_row_with_decor};
use crate::icons::{ICON_ARCHIVE, ICON_SEARCH, ICON_STAR, ICON_TRASH_2, lucide_icon};
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, AppContext as _, ClickEvent, Context, Div, Focusable as _, InteractiveElement,
    IntoElement as _, MouseButton, ParentElement, StatefulInteractiveElement, Styled, Window, div,
    prelude::FluentBuilder as _, px, size,
};
use gpui_component::Sizable as _;
use gpui_component::input::Input;
use gpui_component::menu::{ContextMenuExt as _, PopupMenuItem};
use gpui_component::v_virtual_list;
use mail_core::domain::{MessageRecord, PendingActionKind};
use mail_core::presentation::{BadgeTone, MessageDensity, tr};
use mail_core::threading::build_jwz_thread_rows;
use std::collections::HashSet;
use std::rc::Rc;

impl TmailShell {
    pub(crate) fn render_message_list(
        &self,
        p: &TmailPalette,
        visible_indices: &[usize],
        list_width_px: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let density_chip = |id: &'static str, label: &'static str, d: MessageDensity| {
            let active = self.density == d;
            div()
                .id(id)
                .px(p.sp(6.0))
                .py(p.sp(2.0))
                .rounded(p.r_sm)
                .bg(if active { p.selected } else { p.subtle_fill })
                .text_size(p.sp(11.0))
                .text_color(if active { p.accent } else { p.text_secondary })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.density = d;
                    this.settings.message_density = d;
                    this.persist_settings();
                    cx.notify();
                }))
                .child(label)
        };

        let filter_chip = |id: &'static str, label: &'static str, f: QuickFilter| {
            let active = self.filter == f;
            div()
                .id(id)
                .px(p.sp(6.0))
                .py(p.sp(2.0))
                .rounded(p.r_sm)
                .bg(if active { p.selected } else { p.subtle_fill })
                .text_size(p.sp(11.0))
                .text_color(if active { p.accent } else { p.text_secondary })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.filter = f;
                    cx.notify();
                }))
                .child(label)
        };

        let quick_query_chip = |id: &'static str, label: &'static str, query_val: &'static str| {
            div()
                .id(id)
                .px(p.sp(6.0))
                .py(p.sp(2.0))
                .rounded(p.r_sm)
                .bg(p.subtle_fill)
                .text_size(p.sp(10.5))
                .text_color(p.text_secondary)
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.search_query = query_val.to_owned();
                    this.search_input.update(cx, |s, cx| {
                        s.set_value(query_val.to_owned(), window, cx);
                    });
                    this.server_matched_uids = None;
                    this.reload_messages_from_vault(cx);
                    cx.notify();
                }))
                .child(label)
        };

        enum VirtualListEntry {
            DateHeader(String),
            Message {
                msg_idx: usize,
                depth: u8,
                thread_badge: Option<(usize, bool)>,
            },
        }

        struct FlatRowMeta {
            msg_idx: usize,
            depth: u8,
            thread_badge: Option<(usize, bool)>,
        }

        let flat_rows: Vec<FlatRowMeta> = if self.settings.threaded_view {
            let filtered_recs: Vec<MessageRecord> = visible_indices
                .iter()
                .map(|&i| self.messages[i].clone())
                .collect();
            build_jwz_thread_rows(&filtered_recs, &self.collapsed_thread_roots)
                .into_iter()
                .map(|tr| FlatRowMeta {
                    msg_idx: visible_indices[tr.message_index],
                    depth: tr.depth,
                    thread_badge: if tr.is_root && tr.total_in_thread > 1 {
                        Some((
                            tr.total_in_thread,
                            self.collapsed_thread_roots.contains(&tr.thread_root_id),
                        ))
                    } else {
                        None
                    },
                })
                .collect()
        } else {
            visible_indices
                .iter()
                .map(|&msg_idx| FlatRowMeta {
                    msg_idx,
                    depth: 0,
                    thread_badge: None,
                })
                .collect()
        };

        let ordered_ids: Vec<String> = flat_rows
            .iter()
            .map(|r| self.messages[r.msg_idx].id.clone())
            .collect();
        let message_count = flat_rows.len();

        let width_px = px(list_width_px.max(260.0));
        let row_h = px(f32::from(self.density.row_height_px()));
        let header_h = p.sp(28.0);
        let mut display_entries: Vec<VirtualListEntry> = Vec::with_capacity(flat_rows.len() + 8);
        let mut item_sizes = Vec::with_capacity(flat_rows.len() + 8);
        let mut last_date_group: Option<String> = None;

        for r in flat_rows {
            let dg = self.messages[r.msg_idx].date_group.clone();
            if !dg.is_empty() && last_date_group.as_ref() != Some(&dg) {
                last_date_group = Some(dg.clone());
                display_entries.push(VirtualListEntry::DateHeader(dg));
                item_sizes.push(size(width_px, header_h));
            }
            display_entries.push(VirtualListEntry::Message {
                msg_idx: r.msg_idx,
                depth: r.depth,
                thread_badge: r.thread_badge,
            });
            item_sizes.push(size(width_px, row_h));
        }

        let item_sizes = Rc::new(item_sizes);
        let display_rc = Rc::new(display_entries);
        let ordered_ids_rc = Rc::new(ordered_ids);
        let selected_id = self.selected_msg_id.clone();
        let multi_selected_ids = self.selected_msg_ids.clone();
        let multi_count = multi_selected_ids.len();
        let lang = self.settings.language;
        let active_folder_kind = self
            .folders
            .iter()
            .find(|f| f.id == self.active_folder_id)
            .map(|f| f.kind);
        let in_purge_folder = self.active_folder_id.eq_ignore_ascii_case("trash")
            || self.active_folder_id.eq_ignore_ascii_case("spam")
            || matches!(
                active_folder_kind,
                Some(mail_core::presentation::FolderKind::Trash)
                    | Some(mail_core::presentation::FolderKind::Spam)
            );
        let is_spam_folder = self.active_folder_id.eq_ignore_ascii_case("spam")
            || matches!(
                active_folder_kind,
                Some(mail_core::presentation::FolderKind::Spam)
            );
        let purge_folder_label = if is_spam_folder {
            tr(lang, "Spam", "垃圾邮件")
        } else {
            tr(lang, "Trash", "废纸篓")
        };
        let confirming_empty = self
            .pending_empty_folder_confirm
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case(&self.active_folder_id));
        let (dang_bg, dang_fg, dang_bdr) = p.badge_colors(BadgeTone::Danger);
        let has_accounts = !self.accounts.is_empty();
        let palette = *p;
        let search_is_focused = self.search_input.read(cx).focus_handle(cx).is_focused(window);
        let list_focused =
            self.keyboard_focus_visible && self.focus_region == FocusRegion::MessageList;

        div()
            .w_full()
            .h_full()
            .bg(p.list)
            .border_r_1()
            .when(list_focused, |d| d.border_t_2().border_color(p.accent))
            .when(!list_focused, |d| d.border_color(p.border_subtle))
            .flex()
            .flex_col()
            .child(
                div()
                    .p(p.sp(10.0))
                    .border_b_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .id("search-box-trigger")
                            .px(p.sp(8.0))
                            .py(p.sp(2.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .border_1()
                            .border_color(if search_is_focused {
                                p.accent
                            } else {
                                p.border_subtle
                            })
                            .flex()
                            .items_center()
                            .gap(p.sp(6.0))
                            .child(lucide_icon(ICON_SEARCH, p.sp(13.0), p.text_tertiary))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        Input::new(&self.search_input)
                                            .small()
                                            .appearance(false)
                                            .bordered(false),
                                    ),
                            )
                            .when(!self.search_query.is_empty(), |d| {
                                d.child(
                                    div()
                                        .id("btn-search-clear-inline")
                                        .px(p.sp(5.0))
                                        .py(p.sp(1.0))
                                        .rounded(p.r_sm)
                                        .bg(p.list)
                                        .text_size(p.sp(10.5))
                                        .text_color(p.text_secondary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.search_query.clear();
                                            this.search_input.update(cx, |s, cx| {
                                                s.set_value("", window, cx);
                                            });
                                            this.server_matched_uids = None;
                                            this.reload_messages_from_vault(cx);
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Clear", "清除")),
                                )
                            }),
                    )
                    .when(search_is_focused || !self.search_query.trim().is_empty(), |d| {
                        let (priv_bg, priv_fg, _) = p.badge_colors(BadgeTone::Privacy);
                        d.child(
                            div()
                                .px(p.sp(8.0))
                                .py(p.sp(5.0))
                                .rounded(p.r_sm)
                                .bg(p.raised)
                                .border_1()
                                .border_color(p.border_subtle)
                                .flex()
                                .flex_col()
                                .gap(p.sp(4.0))
                                .child(
                                    div()
                                        .text_size(p.sp(10.5))
                                        .text_color(p.text_secondary)
                                        .child(tr(
    lang,
    "1: Local metadata (from:/to:/has:attachment) · 2: Cached body FTS5 (CJK Bigram)",
    "1：本地元数据 (from:/to:/has:attachment) · 2：缓存正文 FTS5（中文双字检索）",
)),
                                )
                                .child(
                                    div()
                                        .id("btn-server-imap-search")
                                        .px(p.sp(6.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_sm)
                                        .bg(priv_bg)
                                        .text_size(p.sp(10.5))
                                        .text_color(priv_fg)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.trigger_server_imap_search(cx);
                                            cx.notify();
                                        }))
                                        .child(if self.server_search_in_flight {
                                            tr(
                                                lang,
                                                "3: Searching Server via IMAP SEARCH...",
                                                "3：正在通过 IMAP SEARCH 搜索服务器...",
                                            )
                                        } else {
                                            tr(
                                                lang,
                                                "3: Search Server via IMAP SEARCH (Explicit Egress)",
                                                "3：通过 IMAP SEARCH 搜索服务器（显式外联）",
                                            )
                                        }),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(4.0))
                            .child(quick_query_chip(
                                "q-unread",
                                tr(lang, "Unread", "未读"),
                                "is:unread",
                            ))
                            .child(quick_query_chip(
                                "q-star",
                                tr(lang, "Starred", "星标"),
                                "is:starred",
                            ))
                            .child(quick_query_chip(
                                "q-att",
                                tr(lang, "Has Attachment", "含附件"),
                                "has:attachment",
                            ))
                            .when(!self.search_query.is_empty(), |d| {
                                d.child(quick_query_chip("q-clear", tr(lang, "Clear", "清除"), ""))
                            })
                            .when(self.server_matched_uids.is_some(), |d| {
                                d.child(
                                    div()
                                        .id("q-clear-server-filter")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.selected)
                                        .text_size(p.sp(10.0))
                                        .text_color(p.accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.server_matched_uids = None;
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Clear Server Filter", "清除服务端筛选")),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(6.0))
                                    .child(
                                        div()
                                            .text_size(p.sp(12.5))
                                            .text_color(p.text_primary)
                                            .child(format!("{} ({message_count})", tr(lang, "Messages", "邮件"))),
                                    )
                                    .child(
                                        div()
                                            .id("btn-jwz-thread-toggle")
                                            .px(p.sp(6.0))
                                            .py(p.sp(2.0))
                                            .rounded(p.r_sm)
                                            .bg(if self.settings.threaded_view {
                                                p.selected
                                            } else {
                                                p.subtle_fill
                                            })
                                            .text_size(p.sp(10.5))
                                            .text_color(if self.settings.threaded_view {
                                                p.accent
                                            } else {
                                                p.text_secondary
                                            })
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.settings.threaded_view =
                                                    !this.settings.threaded_view;
                                                this.persist_settings();
                                                cx.notify();
                                            }))
                                            .child(if self.settings.threaded_view {
                                                tr(lang, "Threaded (JWZ)", "会话树 (JWZ)")
                                            } else {
                                                tr(lang, "Flat", "平铺")
                                            }),
                                    )
                                    .when(has_accounts, |b| {
                                        let fid = self.active_folder_id.clone();
                                        let syncing = self.folder_sync_in_flight;
                                        b.child(
                                            div()
                                                .id("btn-sync-active-folder")
                                                .px(p.sp(6.0))
                                                .py(p.sp(2.0))
                                                .rounded(p.r_sm)
                                                .bg(if syncing {
                                                    p.selected
                                                } else {
                                                    p.subtle_fill
                                                })
                                                .text_size(p.sp(10.5))
                                                .text_color(if syncing {
                                                    p.accent
                                                } else {
                                                    p.text_secondary
                                                })
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.trigger_folder_sync(fid.clone(), cx);
                                                }))
                                                .child(if syncing {
                                                    tr(lang, "Syncing…", "同步中…")
                                                } else {
                                                    tr(lang, "Sync Folder", "同步此文件夹")
                                                }),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(p.sp(4.0))
                                    .child(density_chip("den-84", "84px", MessageDensity::Comfortable))
                                    .child(density_chip("den-60", "60px", MessageDensity::Compact))
                                    .child(density_chip("den-34", "34px", MessageDensity::List)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(4.0))
                            .child(filter_chip("flt-all", tr(lang, "All", "全部"), QuickFilter::All))
                            .child(filter_chip("flt-unread", tr(lang, "Unread", "未读"), QuickFilter::Unread))
                            .child(filter_chip("flt-starred", tr(lang, "Starred", "星标"), QuickFilter::Starred))
                            .child(filter_chip("flt-att", tr(lang, "Attach", "附件"), QuickFilter::Attachments))
                            .child(filter_chip("flt-contacts", tr(lang, "Contacts", "联系人"), QuickFilter::Contacts))
                            .child(filter_chip("flt-sec", tr(lang, "Security", "安全"), QuickFilter::Security)),
                    )
                    .when(in_purge_folder && message_count > 0, |d| {
                        let active_fid = self.active_folder_id.clone();
                        d.child(
                            div()
                                .px(p.sp(8.0))
                                .py(p.sp(5.0))
                                .rounded(p.r_md)
                                .bg(if confirming_empty { dang_bg } else { p.raised })
                                .border_1()
                                .border_color(if confirming_empty {
                                    dang_bdr
                                } else {
                                    p.border_subtle
                                })
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(p.sp(6.0))
                                .child(
                                    div()
                                        .text_size(p.sp(10.5))
                                        .text_color(if confirming_empty {
                                            dang_fg
                                        } else {
                                            p.text_secondary
                                        })
                                        .child(if confirming_empty {
                                            if lang.is_zh() {
                                                format!("是否永久删除{purge_folder_label}中的全部 {message_count} 封邮件及加密附件？")
                                            } else {
                                                format!(
                                                    "Permanently erase all {message_count} item(s) & encrypted blobs in {purge_folder_label}?"
                                                )
                                            }
                                        } else if lang.is_zh() {
                                            format!("{purge_folder_label}中共有 {message_count} 封邮件。")
                                        } else {
                                            format!(
                                                "{purge_folder_label} holds {message_count} item(s)."
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(4.0))
                                        .when(!confirming_empty, |b| {
                                            let fid = active_fid.clone();
                                            b.child(
                                                div()
                                                    .id("btn-empty-folder")
                                                    .px(p.sp(8.0))
                                                    .py(p.sp(3.0))
                                                    .rounded(p.r_sm)
                                                    .bg(p.subtle_fill)
                                                    .border_1()
                                                    .border_color(dang_bdr)
                                                    .text_size(p.sp(10.5))
                                                    .text_color(dang_fg)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.pending_empty_folder_confirm =
                                                            Some(fid.clone());
                                                        cx.notify();
                                                    }))
                                                    .child(if lang.is_zh() {
                                                        format!("清空{purge_folder_label}")
                                                    } else {
                                                        format!("Empty {purge_folder_label}")
                                                    }),
                                            )
                                        })
                                        .when(confirming_empty, |b| {
                                            b.child(
                                                div()
                                                    .id("btn-empty-folder-confirm")
                                                    .px(p.sp(8.0))
                                                    .py(p.sp(3.0))
                                                    .rounded(p.r_sm)
                                                    .bg(p.status_danger)
                                                    .text_size(p.sp(10.5))
                                                    .text_color(p.text_on_accent)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.confirm_empty_active_folder(cx);
                                                    }))
                                                    .child(tr(lang, "Confirm Empty", "确认清空")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-empty-folder-cancel")
                                                    .px(p.sp(8.0))
                                                    .py(p.sp(3.0))
                                                    .rounded(p.r_sm)
                                                    .bg(p.subtle_fill)
                                                    .text_size(p.sp(10.5))
                                                    .text_color(p.text_primary)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.pending_empty_folder_confirm = None;
                                                        cx.notify();
                                                    }))
                                                    .child(tr(lang, "Cancel", "取消")),
                                            )
                                        }),
                                ),
                        )
                    })
                    .when(multi_count > 1, |d| {
                        d.child(
                            div()
                                .px(p.sp(8.0))
                                .py(p.sp(5.0))
                                .rounded(p.r_md)
                                .bg(p.selected)
                                .border_1()
                                .border_color(p.accent)
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(p.sp(5.0))
                                .child(
                                    div()
                                        .text_size(p.sp(11.0))
                                        .text_color(p.accent)
                                        .child(if lang.is_zh() {
                                            format!("已选 {multi_count} 封")
                                        } else {
                                            format!("{multi_count} selected")
                                        }),
                                )
                                .child(
                                    div()
                                        .id("batch-mark-read")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .text_size(p.sp(10.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.batch_set_read(false, cx);
                                        }))
                                        .child(tr(lang, "Read", "标为已读")),
                                )
                                .child(
                                    div()
                                        .id("batch-mark-unread")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .text_size(p.sp(10.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.batch_set_read(true, cx);
                                        }))
                                        .child(tr(lang, "Unread", "标为未读")),
                                )
                                .child(
                                    div()
                                        .id("batch-star")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(3.0))
                                        .text_size(p.sp(10.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.batch_toggle_star(cx);
                                        }))
                                        .child(lucide_icon(ICON_STAR, p.sp(11.0), p.text_primary))
                                        .child(tr(lang, "Star", "加星")),
                                )
                                .child(
                                    div()
                                        .id("batch-archive")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(3.0))
                                        .text_size(p.sp(10.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.batch_move_folder("archive", "Archived", cx);
                                        }))
                                        .child(lucide_icon(
                                            ICON_ARCHIVE,
                                            p.sp(11.0),
                                            p.text_primary,
                                        ))
                                        .child(tr(lang, "Archive", "归档")),
                                )
                                .child(
                                    div()
                                        .id("batch-delete")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(3.0))
                                        .text_size(p.sp(10.5))
                                        .text_color(p.status_danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if in_purge_folder {
                                                let ids: Vec<String> =
                                                    this.selected_msg_ids.iter().cloned().collect();
                                                this.pending_perm_delete_ids = Some(ids);
                                                cx.notify();
                                            } else {
                                                this.batch_move_folder("trash", "Deleted", cx);
                                            }
                                        }))
                                        .child(lucide_icon(
                                            ICON_TRASH_2,
                                            p.sp(11.0),
                                            p.status_danger,
                                        ))
                                        .child(if in_purge_folder {
                                            tr(lang, "Delete Permanently", "彻底删除")
                                        } else {
                                            tr(lang, "Delete", "删除")
                                        }),
                                )
                                .child(
                                    div()
                                        .id("batch-clear")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.chrome)
                                        .text_size(p.sp(10.5))
                                        .text_color(p.text_secondary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.clear_multi_selection(cx);
                                        }))
                                        .child(tr(lang, "Clear", "清除")),
                                ),
                        )
                    })
                    .when(self.pending_perm_delete_ids.is_some(), |d| {
                        let cnt = self
                            .pending_perm_delete_ids
                            .as_ref()
                            .map_or(0, Vec::len);
                        d.child(
                            div()
                                .px(p.sp(8.0))
                                .py(p.sp(5.0))
                                .rounded(p.r_md)
                                .bg(dang_bg)
                                .border_1()
                                .border_color(dang_bdr)
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(p.sp(6.0))
                                .child(
                                    div()
                                        .text_size(p.sp(10.5))
                                        .text_color(dang_fg)
                                        .child(if lang.is_zh() {
                                            format!("确认彻底删除 {cnt} 封邮件及其加密附件？")
                                        } else {
                                            format!(
                                                "Permanently delete {cnt} message(s) & encrypted blobs?"
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(4.0))
                                        .child(
                                            div()
                                                .id("btn-perm-del-confirm")
                                                .px(p.sp(8.0))
                                                .py(p.sp(3.0))
                                                .rounded(p.r_sm)
                                                .bg(p.status_danger)
                                                .text_size(p.sp(10.5))
                                                .text_color(p.text_on_accent)
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.confirm_permanent_delete_messages(cx);
                                                }))
                                                .child(tr(lang, "Confirm Purge", "确认彻底删除")),
                                        )
                                        .child(
                                            div()
                                                .id("btn-perm-del-cancel")
                                                .px(p.sp(8.0))
                                                .py(p.sp(3.0))
                                                .rounded(p.r_sm)
                                                .bg(p.subtle_fill)
                                                .text_size(p.sp(10.5))
                                                .text_color(p.text_primary)
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.pending_perm_delete_ids = None;
                                                    cx.notify();
                                                }))
                                                .child(tr(lang, "Cancel", "取消")),
                                        ),
                                ),
                        )
                    }),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .when(display_rc.is_empty(), |d| {
                        d.p(p.sp(16.0)).child(
                            div()
                                .p(p.sp(12.0))
                                .rounded(p.r_lg)
                                .bg(p.raised)
                                .border_1()
                                .border_color(p.border_subtle)
                                .flex()
                                .flex_col()
                                .gap(p.sp(8.0))
                                .child(
                                    div()
                                        .text_size(p.sp(12.5))
                                        .text_color(p.text_primary)
                                        .child(if has_accounts {
                                            tr(
                                                lang,
                                                "No encrypted messages match this view.",
                                                "当前视图下没有匹配的加密邮件。",
                                            )
                                        } else {
                                            tr(
                                                lang,
                                                "No encrypted mail accounts configured.",
                                                "尚未配置任何加密邮箱账户。",
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_secondary)
                                        .child(if has_accounts {
                                            tr(
                                                lang,
                                                "Try clearing active search or quick filters, or compose a new message.",
                                                "请尝试清除当前搜索或快捷筛选，或点击写新邮件。",
                                            )
                                        } else {
                                            tr(
                                                lang,
                                                "Your SQLCipher vault is initialized with zero auto-reseeded demo data. Connect an IMAP/SMTP or JMAP account over Strict TLS to begin.",
                                                "本地 SQLCipher 加密保险库已就绪（不含演示数据）。请通过严格 TLS 连接 IMAP/SMTP 或 JMAP 账户开始使用。",
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap(p.sp(6.0))
                                        .when(!has_accounts, |b| {
                                            b.child(
                                                div()
                                                    .id("btn-empty-add-account")
                                                    .px(p.sp(10.0))
                                                    .py(p.sp(5.0))
                                                    .rounded(p.r_md)
                                                    .bg(p.accent)
                                                    .text_size(p.sp(11.5))
                                                    .text_color(p.text_on_accent)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, window, cx| {
                                                        this.wizard.editing_account_id = None;
                                                        this.wizard.open = true;
                                                        this.sync_wizard_inputs(window, cx);
                                                        cx.notify();
                                                    }))
                                                    .child(tr(lang, "Add Mail Account (IMAP / JMAP)", "添加邮箱账户（IMAP / JMAP）")),
                                            )
                                        })
                                        .when(has_accounts, |b| {
                                            b.child(
                                                div()
                                                    .id("btn-empty-clear-filter")
                                                    .px(p.sp(8.0))
                                                    .py(p.sp(4.0))
                                                    .rounded(p.r_md)
                                                    .bg(p.accent)
                                                    .text_size(p.sp(11.5))
                                                    .text_color(p.text_on_accent)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, window, cx| {
                                                        this.search_query.clear();
                                                        this.search_input.update(cx, |s, cx| {
                                                            s.set_value("", window, cx);
                                                        });
                                                        this.server_matched_uids = None;
                                                        this.active_tag_filter = None;
                                                        this.filter = QuickFilter::All;
                                                        this.reload_messages_from_vault(cx);
                                                        cx.notify();
                                                    }))
                                                    .child(tr(lang, "Show All Messages", "显示全部邮件")),
                                            )
                                        }),
                                ),
                        )
                    })
                    .when(!display_rc.is_empty(), |d| {
                        let shell_weak_rows = cx.entity().downgrade();
                        d.child(
                            v_virtual_list(
                                cx.entity().clone(),
                                "tmail-msg-vlist",
                                item_sizes,
                                move |shell, range, _window, cx| {
                                    range
                                        .map(|vis_pos| -> AnyElement {
                                            match &display_rc[vis_pos] {
                                                VirtualListEntry::DateHeader(label) => div()
                                                    .w_full()
                                                    .h(header_h)
                                                    .pl(palette.sp(12.0))
                                                    .pr(palette.sp(18.0))
                                                    .bg(palette.chrome)
                                                    .border_b_1()
                                                    .border_color(palette.border_subtle)
                                                    .flex()
                                                    .items_center()
                                                    .text_size(palette.sp(10.5))
                                                    .text_color(palette.text_tertiary)
                                                    .child(mail_core::presentation::localized_date_group(
                                                        lang,
                                                        label,
                                                    ))
                                                    .into_any_element(),
                                                VirtualListEntry::Message {
                                                    msg_idx,
                                                    depth,
                                                    thread_badge,
                                                } => {
                                                    let msg_idx = *msg_idx;
                                                    let depth = *depth;
                                                    let badge = *thread_badge;
                                                    let rec = &shell.messages[msg_idx];
                                                    let mut row_vm = record_to_row(rec);
                                                    row_vm.time_label = mail_core::presentation::localized_time_label(
                                                        lang,
                                                        &row_vm.time_label,
                                                    );
                                                    let is_sel = rec.id == selected_id;
                                                    let is_multi =
                                                        multi_selected_ids.contains(&rec.id);
                                                    let msg_id_dbl = rec.id.clone();
                                                    let subj_dbl = rec.subject.clone();
                                                    let msg_id_mid = rec.id.clone();
                                                    let subj_mid = rec.subject.clone();
                                                    let msg_id_ctx = rec.id.clone();
                                                    let acct_id_ctx = rec.account_id.clone();
                                                    let subj_ctx = rec.subject.clone();
                                                    let unread_ctx = rec.unread;
                                                    let starred_ctx = rec.starred;
                                                    let ids_rc = ordered_ids_rc.clone();
                                                    let sw = shell_weak_rows.clone();
                                                    let row_tags: Vec<String> =
                                                        serde_json::from_str(&rec.tags_json)
                                                            .unwrap_or_default();
                                                    let matched_acct = shell
                                                        .accounts
                                                        .iter()
                                                        .find(|a| a.id == rec.account_id);
                                                    let acct_label = if shell.active_account_id.is_none()
                                                    {
                                                        matched_acct.map(|a| a.label.as_str())
                                                    } else {
                                                        None
                                                    };
                                                    let acct_color_idx = matched_acct
                                                        .map(|a| usize::from(a.color_index))
                                                        .unwrap_or(0);
                                                    let drag_payload = if is_multi
                                                        && multi_selected_ids.len() > 1
                                                    {
                                                        let selected_recs: Vec<&MessageRecord> =
                                                            shell
                                                                .messages
                                                                .iter()
                                                                .filter(|m| {
                                                                    multi_selected_ids
                                                                        .contains(&m.id)
                                                                })
                                                                .collect();
                                                        let count = selected_recs.len();
                                                        DraggedMessages {
                                                            account_ids: selected_recs
                                                                .iter()
                                                                .map(|m| m.account_id.clone())
                                                                .collect(),
                                                            message_ids: selected_recs
                                                                .iter()
                                                                .map(|m| m.id.clone())
                                                                .collect(),
                                                            label: if lang.is_zh() {
                                                                format!("移动 {count} 封邮件")
                                                            } else {
                                                                format!("Move {count} messages")
                                                            },
                                                        }
                                                    } else {
                                                        DraggedMessages {
                                                            account_ids: vec![
                                                                rec.account_id.clone(),
                                                            ],
                                                            message_ids: vec![rec.id.clone()],
                                                            label: if lang.is_zh() {
                                                                format!("移动：{}", rec.subject)
                                                            } else {
                                                                format!("Move: {}", rec.subject)
                                                            },
                                                        }
                                                    };

                                                    div()
                                                        .id(("msg-row", msg_idx))
                                                        .w_full()
                                                        .cursor_pointer()
                                                        .on_drag(drag_payload, move |drag, _, _, cx| {
                                                            let lbl = drag.label.clone();
                                                            cx.new(|_| DragMessageBadge {
                                                                label: lbl,
                                                                palette,
                                                            })
                                                        })
                                                        .on_click(cx.listener(
                                                            move |this, ev: &ClickEvent, window, cx| {
                                                                if ev.click_count() >= 2 {
                                                                    this.open_message_in_tab(
                                                                        &msg_id_dbl,
                                                                        &subj_dbl,
                                                                        cx,
                                                                    );
                                                                    return;
                                                                }
                                                                let mods = ev.modifiers();
                                                                let ctrl = mods.control
                                                                    || mods.platform;
                                                                let shift = mods.shift;
                                                                if !ctrl
                                                                    && !shift
                                                                    && this.settings.threaded_view
                                                                    && badge.is_some()
                                                                    && this.selected_msg_id
                                                                        == this.messages[msg_idx].id
                                                                {
                                                                    let filtered_recs: Vec<
                                                                        MessageRecord,
                                                                    > = this
                                                                        .visible_message_indices()
                                                                        .into_iter()
                                                                        .map(|i| {
                                                                            this.messages[i].clone()
                                                                        })
                                                                        .collect();
                                                                    if let Some(tr) =
                                                                        build_jwz_thread_rows(
                                                                            &filtered_recs,
                                                                            &HashSet::new(),
                                                                        )
                                                                        .into_iter()
                                                                        .find(|r| {
                                                                            filtered_recs
                                                                                .get(
                                                                                    r.message_index,
                                                                                )
                                                                                .is_some_and(|m| {
                                                                                    m.id == this
                                                                                        .messages
                                                                                        [msg_idx]
                                                                                        .id
                                                                                })
                                                                        })
                                                                    {
                                                                        if !this
                                                                            .collapsed_thread_roots
                                                                            .remove(
                                                                                &tr.thread_root_id,
                                                                            )
                                                                        {
                                                                            this.collapsed_thread_roots
                                                                                .insert(
                                                                                    tr.thread_root_id,
                                                                                );
                                                                        }
                                                                        cx.notify();
                                                                        return;
                                                                    }
                                                                }
                                                                this.select_message_with_modifiers(
                                                                    msg_idx,
                                                                    &ids_rc,
                                                                    ctrl,
                                                                    shift,
                                                                    window,
                                                                    cx,
                                                                );
                                                            },
                                                        ))
                                                        .on_mouse_down(
                                                            MouseButton::Middle,
                                                            cx.listener(move |this, _, _, cx| {
                                                                this.open_message_in_tab(
                                                                    &msg_id_mid,
                                                                    &subj_mid,
                                                                    cx,
                                                                );
                                                                cx.stop_propagation();
                                                            }),
                                                        )
                                                        .context_menu(move |menu, _window, _cx| {
                                                            let sw_tab = sw.clone();
                                                            let sw_rep = sw.clone();
                                                            let sw_fwd = sw.clone();
                                                            let sw_read = sw.clone();
                                                            let sw_star = sw.clone();
                                                            let sw_arc = sw.clone();
                                                            let sw_del = sw.clone();
                                                            let mid1 = msg_id_ctx.clone();
                                                            let sub1 = subj_ctx.clone();
                                                            let mid2 = msg_id_ctx.clone();
                                                            let mid3 = msg_id_ctx.clone();
                                                            let mid4 = msg_id_ctx.clone();
                                                            let aid4 = acct_id_ctx.clone();
                                                            let mid5 = msg_id_ctx.clone();
                                                            let aid5 = acct_id_ctx.clone();
                                                            let mid6 = msg_id_ctx.clone();
                                                            let mid7 = msg_id_ctx.clone();
                                                            menu.item(
                                                                PopupMenuItem::new(tr(
                                                                    lang,
                                                                    "Open in New Tab",
                                                                    "在新标签页中打开",
                                                                ))
                                                                .on_click(move |_, _, cx| {
                                                                    let _ = sw_tab.update(
                                                                        cx,
                                                                        |this, cx| {
                                                                            this.open_message_in_tab(
                                                                                &mid1,
                                                                                &sub1,
                                                                                cx,
                                                                            );
                                                                        },
                                                                    );
                                                                }),
                                                            )
                                                            .separator()
                                                            .item(
                                                                PopupMenuItem::new(tr(
                                                                    lang,
                                                                    "Reply",
                                                                    "回复",
                                                                )).on_click(
                                                                    move |_, window, cx| {
                                                                        let _ = sw_rep.update(
                                                                            cx,
                                                                            |this, cx| {
                                                                                this.select_message_by_id(&mid2, cx);
                                                                                this.open_reply_composer(false, window, cx);
                                                                            },
                                                                        );
                                                                    },
                                                                ),
                                                            )
                                                            .item(
                                                                PopupMenuItem::new(tr(
                                                                    lang,
                                                                    "Forward",
                                                                    "转发",
                                                                ))
                                                                    .on_click(move |_, window, cx| {
                                                                        let _ = sw_fwd.update(
                                                                            cx,
                                                                            |this, cx| {
                                                                                this.select_message_by_id(&mid3, cx);
                                                                                this.open_forward_composer(window, cx);
                                                                            },
                                                                        );
                                                                    }),
                                                            )
                                                            .separator()
                                                            .item(
                                                                PopupMenuItem::new(
                                                                    if unread_ctx {
                                                                        tr(lang, "Mark Read", "标为已读")
                                                                    } else {
                                                                        tr(lang, "Mark Unread", "标为未读")
                                                                    },
                                                                )
                                                                .on_click(move |_, _, cx| {
                                                                    let _ = sw_read.update(
                                                                        cx,
                                                                        |this, cx| {
                                                                            let _ = this
                                                                                .vault
                                                                                .set_message_read_state(
                                                                                    &aid4,
                                                                                    &mid4,
                                                                                    !unread_ctx,
                                                                                );
                                                                            this.reload_messages_from_vault(cx);
                                                                            cx.notify();
                                                                        },
                                                                    );
                                                                }),
                                                            )
                                                            .item(
                                                                PopupMenuItem::new(
                                                                    if starred_ctx {
                                                                        tr(lang, "Unstar", "取消星标")
                                                                    } else {
                                                                        tr(lang, "Star", "加星标")
                                                                    },
                                                                )
                                                                .on_click(move |_, _, cx| {
                                                                    let _ = sw_star.update(
                                                                        cx,
                                                                        |this, cx| {
                                                                            let _ = this
                                                                                .vault
                                                                                .queue_local_flag_mutation(
                                                                                    &aid5,
                                                                                    &mid5,
                                                                                    PendingActionKind::SetStarred,
                                                                                    !starred_ctx,
                                                                                );
                                                                            this.reload_messages_from_vault(cx);
                                                                            cx.notify();
                                                                        },
                                                                    );
                                                                }),
                                                            )
                                                            .separator()
                                                            .item(
                                                                PopupMenuItem::new(tr(
                                                                    lang,
                                                                    "Archive",
                                                                    "归档",
                                                                ))
                                                                    .on_click(move |_, _, cx| {
                                                                        let _ = sw_arc.update(
                                                                            cx,
                                                                            |this, cx| {
                                                                                this.select_message_by_id(&mid6, cx);
                                                                                this.trigger_move_with_undo("archive", "Archived", cx);
                                                                            },
                                                                        );
                                                                    }),
                                                            )
                                                            .item(
                                                                PopupMenuItem::new(tr(
                                                                    lang,
                                                                    "Delete",
                                                                    "删除",
                                                                ))
                                                                    .on_click(move |_, _, cx| {
                                                                        let _ = sw_del.update(
                                                                            cx,
                                                                            |this, cx| {
                                                                                this.select_message_by_id(&mid7, cx);
                                                                                this.trigger_move_with_undo("trash", "Deleted", cx);
                                                                            },
                                                                        );
                                                                    }),
                                                            )
                                                        })
                                                        .child(render_message_row_with_decor(
                                                            &palette,
                                                            &row_vm,
                                                            shell.density,
                                                            is_sel,
                                                            is_multi,
                                                            depth,
                                                            badge,
                                                            Some(MessageRowDecor {
                                                                starred: starred_ctx,
                                                                tags: &row_tags,
                                                                account_label: acct_label,
                                                                account_color_idx: acct_color_idx,
                                                            }),
                                                        ))
                                                        .into_any_element()
                                                }
                                            }
                                        })
                                        .collect::<Vec<AnyElement>>()
                                },
                            )
                            .track_scroll(&self.list_scroll_handle),
                        )
                        .child(
                            gpui_component::scroll::Scrollbar::vertical(&self.list_scroll_handle),
                        )
                    }),
            )
            .when(
                self.active_account_id
                    .as_ref()
                    .is_some_and(|id| self.configured_endpoint_accounts.contains(id))
                    || self
                        .folders
                        .iter()
                        .find(|f| f.id == self.active_folder_id)
                        .is_some_and(|f| self.configured_endpoint_accounts.contains(&f.account_id)),
                |d| {
                    d.child(
                        div()
                            .px(p.sp(10.0))
                            .py(p.sp(6.0))
                            .border_t_1()
                            .border_color(p.border_subtle)
                            .bg(p.chrome)
                            .flex()
                            .justify_center()
                            .child(
                                div()
                                    .id("btn-load-older-backfill")
                                    .px(p.sp(10.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(p.border_subtle)
                                    .text_size(p.sp(11.0))
                                    .text_color(if self.backfill_in_flight {
                                        p.accent
                                    } else {
                                        p.text_primary
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.trigger_backfill_older(cx);
                                        cx.notify();
                                    }))
                                    .child(if self.backfill_in_flight {
                                        tr(
                                            lang,
                                            "Loading older headers...",
                                            "正在加载更早的邮件头...",
                                        )
                                    } else {
                                        tr(
                                            lang,
                                            "Load Older Messages (+200)",
                                            "加载更早邮件（+200）",
                                        )
                                    }),
                            ),
                    )
                },
            )
    }
}
