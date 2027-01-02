use super::{
    ActiveTab, DraggedMessages, FocusRegion, TmailShell, can_drop_messages_to_folder,
    collect_sidebar_tags,
};
use crate::icons::{
    ICON_CALENDAR, ICON_CHECK_SQUARE, ICON_CHEVRON_DOWN, ICON_CHEVRON_UP, ICON_INFO, ICON_MAIL,
    ICON_PANEL_LEFT, ICON_PEN_LINE, ICON_SEARCH, ICON_SETTINGS, ICON_SHIELD, ICON_USERS,
    folder_icon_path, lucide_icon,
};
use crate::theme::TmailPalette;
use gpui::{
    Context, Div, Focusable as _, InteractiveElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder as _,
};
use gpui_component::Sizable as _;
use gpui_component::input::Input;
use gpui_component::menu::{ContextMenuExt as _, PopupMenuItem};
use gpui_component::tooltip::Tooltip;
use mail_core::presentation::{BadgeTone, FolderKind, localized_folder_label, tr};
use mail_core::presentation::tokens::LAYOUT;

impl TmailShell {
    pub(crate) fn render_activity_rail(
        &self,
        p: &TmailPalette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let rail_btn = |id: &'static str,
                        icon_path: &'static str,
                        tip_text: &'static str,
                        active: bool| {
            let fg = if active { p.accent } else { p.text_secondary };
            div()
                .id(id)
                .w(p.sp(36.0))
                .h(p.sp(36.0))
                .rounded(p.r_md)
                .bg(if active { p.selected } else { p.chrome })
                .border_1()
                .border_color(if active { p.accent } else { p.border_subtle })
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .tooltip(move |window, cx| Tooltip::new(tip_text).build(window, cx))
                .child(lucide_icon(icon_path, p.sp(17.0), fg))
        };

        let lang = self.settings.language;
        let search_is_focused = self.search_input.read(cx).focus_handle(cx).is_focused(window);
        let sidebar_active = self.show_sidebar;

        div()
            .w(p.sp(f32::from(LAYOUT.activity_rail_width)))
            .h_full()
            .flex_shrink_0()
            .py(p.sp(10.0))
            .bg(p.chrome)
            .border_r_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .items_center()
            .gap(p.sp(8.0))
            .child(
                rail_btn(
                    "rail-sidebar",
                    ICON_PANEL_LEFT,
                    tr(lang, "Toggle Sidebar (Ctrl+B)", "切换侧栏（Ctrl+B）"),
                    sidebar_active,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.show_sidebar = !this.show_sidebar;
                    this.schedule_idle_reclaim(cx);
                    cx.notify();
                })),
            )
            .child(
                rail_btn(
                    "rail-compose",
                    ICON_PEN_LINE,
                    tr(lang, "New Email (Ctrl+N)", "写新邮件（Ctrl+N）"),
                    self.active_tab == ActiveTab::Composer,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_new_composer(window, cx);
                })),
            )
            .child(
                rail_btn(
                    "rail-mail",
                    ICON_MAIL,
                    tr(lang, "Mailbox (Ctrl+1)", "邮箱（Ctrl+1）"),
                    self.active_tab == ActiveTab::Inbox,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.active_tab = ActiveTab::Inbox;
                    this.schedule_idle_reclaim(cx);
                    cx.notify();
                })),
            )
            .child(
                rail_btn(
                    "rail-search",
                    ICON_SEARCH,
                    tr(lang, "Search Messages (Ctrl+F)", "搜索邮件（Ctrl+F）"),
                    search_is_focused,
                )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.active_tab = ActiveTab::Inbox;
                        this.focus_list_search(window, cx);
                    })),
            )
            .child(
                rail_btn(
                    "rail-security",
                    ICON_SHIELD,
                    tr(lang, "Security Center", "安全与隐私中心"),
                    self.active_tab == ActiveTab::SecurityCenter,
                )
                .relative()
                .when(
                    self.security_center
                        .has_attention_dot(self.quarantine_entries.len()),
                    |d| {
                        d.child(
                            div()
                                .absolute()
                                .top(p.sp(3.0))
                                .right(p.sp(3.0))
                                .size(p.sp(6.0))
                                .rounded(p.r_pill)
                                .bg(p.status_warning),
                        )
                    },
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.quarantine_entries = this
                        .vault
                        .list_quarantined_attachments()
                        .unwrap_or_default();
                    this.refresh_outbound_ledger();
                    this.whitelist_rules = this.vault.list_remote_whitelist().unwrap_or_default();
                    this.active_tab = ActiveTab::SecurityCenter;
                    this.schedule_idle_reclaim(cx);
                    cx.notify();
                })),
            )
            .child(
                rail_btn(
                    "rail-calendar",
                    ICON_CALENDAR,
                    tr(lang, "Calendar (Ctrl+2)", "日历（Ctrl+2）"),
                    self.active_tab == ActiveTab::Calendar,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.switch_to_pim_tab(ActiveTab::Calendar, cx);
                })),
            )
            .child(
                rail_btn(
                    "rail-tasks",
                    ICON_CHECK_SQUARE,
                    tr(lang, "Tasks (Ctrl+3)", "任务待办（Ctrl+3）"),
                    self.active_tab == ActiveTab::Tasks,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.switch_to_pim_tab(ActiveTab::Tasks, cx);
                })),
            )
            .child(
                rail_btn(
                    "rail-contacts",
                    ICON_USERS,
                    tr(lang, "Contacts (Ctrl+4)", "联系人（Ctrl+4）"),
                    self.active_tab == ActiveTab::Contacts,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.switch_to_pim_tab(ActiveTab::Contacts, cx);
                })),
            )
            .child(div().flex_1())
            .child(
                rail_btn(
                    "rail-about",
                    ICON_INFO,
                    tr(lang, "About Tmail", "关于 Tmail"),
                    self.show_about_modal,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.show_about_modal = !this.show_about_modal;
                    cx.notify();
                })),
            )
            .child(
                rail_btn(
                    "rail-settings",
                    ICON_SETTINGS,
                    tr(lang, "Settings", "设置"),
                    self.active_tab == ActiveTab::Settings,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.open_settings_tab(cx);
                })),
            )
    }

    pub(crate) fn render_sidebar(&self, p: &TmailPalette, cx: &mut Context<Self>) -> Div {
        let lang = self.settings.language;
        let mut col = div()
            .w_full()
            .p(p.sp(10.0))
            .pr(p.sp(18.0))
            .flex()
            .flex_col()
            .gap(p.sp(10.0))
            .child(
                div()
                    .id("btn-sidebar-new-email")
                    .w_full()
                    .h(p.sp(36.0))
                    .flex_shrink_0()
                    .rounded(p.r_md)
                    .bg(p.accent)
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(p.sp(6.0))
                    .text_size(p.sp(12.5))
                    .text_color(p.text_on_accent)
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.keyboard_focus_visible = false;
                        this.open_new_composer(window, cx);
                    }))
                    .child(lucide_icon(ICON_PEN_LINE, p.sp(15.0), p.text_on_accent))
                    .child(tr(lang, "New Email", "新建邮件")),
            )
            .child(
                div()
                    .w_full()
                    .h(p.sp(32.0))
                    .flex_shrink_0()
                    .px(p.sp(8.0))
                    .rounded(p.r_md)
                    .bg(p.subtle_fill)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(lucide_icon(ICON_SEARCH, p.sp(13.0), p.text_tertiary))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                Input::new(&self.folder_filter_input)
                                    .small()
                                    .appearance(false)
                                    .bordered(false),
                            ),
                    )
                    .when(!self.folder_filter_query.is_empty(), |d| {
                        d.child(
                            div()
                                .id("btn-sidebar-filter-clear")
                                .px(p.sp(4.0))
                                .py(p.sp(1.0))
                                .rounded(p.r_sm)
                                .bg(p.sidebar)
                                .text_size(p.sp(10.0))
                                .text_color(p.text_secondary)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.folder_filter_query.clear();
                                    this.folder_filter_input
                                        .update(cx, |s, cx| s.set_value("", window, cx));
                                    cx.notify();
                                }))
                                .child(tr(lang, "Clear", "清除")),
                        )
                    }),
            );

        col = col.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(p.sp(11.0))
                        .text_color(p.text_tertiary)
                        .child(tr(lang, "ACCOUNTS", "账户")),
                )
                .child(
                    div()
                        .flex()
                        .gap(p.sp(4.0))
                        .child(
                            div()
                                .id("btn-open-wizard")
                                .px(p.sp(6.0))
                                .py(p.sp(2.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .text_size(p.sp(10.5))
                                .text_color(p.accent)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.wizard.open = !this.wizard.open;
                                    if this.wizard.open {
                                        this.sync_wizard_inputs(window, cx);
                                        this.wizard_inputs
                                            .email
                                            .read(cx)
                                            .focus_handle(cx)
                                            .focus(window, cx);
                                    }
                                    cx.notify();
                                }))
                                .child(tr(lang, "+ Account", "+ 账户")),
                        )
                        .child(
                            div()
                                .id("btn-sync-now")
                                .px(p.sp(6.0))
                                .py(p.sp(2.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .text_size(p.sp(10.5))
                                .text_color(if self.sync_in_flight {
                                    p.accent
                                } else {
                                    p.text_primary
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let target = this
                                        .active_account_id
                                        .clone()
                                        .or_else(|| {
                                            this.accounts
                                                .iter()
                                                .find(|a| {
                                                    this.configured_endpoint_accounts.contains(&a.id)
                                                })
                                                .map(|a| a.id.clone())
                                        })
                                        .or_else(|| this.accounts.first().map(|a| a.id.clone()));
                                    if let Some(acct_id) = target {
                                        this.trigger_account_sync(acct_id, cx);
                                    }
                                    cx.notify();
                                }))
                                .child(if self.sync_in_flight {
                                    tr(lang, "Syncing...", "同步中...")
                                } else {
                                    tr(lang, "Sync", "同步")
                                }),
                        )
                        .child(
                            div()
                                .id("btn-sync-all")
                                .px(p.sp(6.0))
                                .py(p.sp(2.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .text_size(p.sp(10.5))
                                .text_color(if self.sync_in_flight {
                                    p.accent
                                } else {
                                    p.text_primary
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.trigger_multi_account_sync(cx);
                                    cx.notify();
                                }))
                                .child(tr(lang, "Sync All", "全部同步")),
                        ),
                ),
        );

        let all_active = self.active_account_id.is_none()
            && self.active_folder_id.eq_ignore_ascii_case("inbox");
        let total_inbox_unread: u32 = self
            .folders
            .iter()
            .filter(|f| f.kind == FolderKind::Inbox)
            .map(|f| f.unread_count)
            .sum();
        col = col.child(
            div()
                .id("acct-unified")
                .px(p.sp(8.0))
                .py(p.sp(6.0))
                .rounded(p.r_md)
                .bg(if all_active { p.selected } else { p.sidebar })
                .flex()
                .items_center()
                .justify_between()
                .text_size(p.sp(12.5))
                .text_color(if all_active { p.accent } else { p.text_primary })
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.select_account_scope(None, cx);
                }))
                .child(tr(lang, "Unified Inbox", "统一收件箱"))
                .when(total_inbox_unread > 0, |d| {
                    d.child(
                        div()
                            .px(p.sp(6.0))
                            .py(p.sp(1.0))
                            .rounded(p.r_pill)
                            .bg(p.accent)
                            .text_size(p.sp(10.0))
                            .text_color(p.text_on_accent)
                            .child(total_inbox_unread.to_string()),
                    )
                }),
        );

        for acct in &self.accounts {
            let active = self.active_account_id.as_deref() == Some(acct.id.as_str());
            let swatch = p.account_color(usize::from(acct.color_index));
            let sync_tag = mail_core::presentation::account_sync_state_label(lang, acct.sync_state);
            let acct_unread: u32 = self
                .folders
                .iter()
                .filter(|f| f.account_id == acct.id && f.kind == FolderKind::Inbox)
                .map(|f| f.unread_count)
                .sum();
            let acct_id = acct.id.clone();
            col = col.child(
                div()
                    .id(SharedString::from(format!("acct-{}", acct.id)))
                    .px(p.sp(8.0))
                    .py(p.sp(6.0))
                    .rounded(p.r_md)
                    .bg(if active { p.selected } else { p.sidebar })
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_account_scope(Some(acct_id.clone()), cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(6.0))
                            .min_w_0()
                            .child(div().size(p.sp(8.0)).rounded(p.r_pill).bg(swatch))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(p.sp(12.0))
                                            .text_color(p.text_primary)
                                            .child(acct.label.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(p.sp(10.0))
                                            .text_color(p.text_tertiary)
                                            .child(acct.email.clone()),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(5.0))
                            .when(acct_unread > 0, |d| {
                                d.child(
                                    div()
                                        .px(p.sp(5.5))
                                        .py(p.sp(1.0))
                                        .rounded(p.r_pill)
                                        .bg(p.accent)
                                        .text_size(p.sp(10.0))
                                        .text_color(p.text_on_accent)
                                        .child(acct_unread.to_string()),
                                )
                            })
                            .child(
                                div()
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_tertiary)
                                    .child(sync_tag),
                            ),
                    ),
            );
        }

        col = col.child(
            div()
                .pt(p.sp(6.0))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(p.sp(11.0))
                        .text_color(p.text_tertiary)
                        .child(tr(lang, "FOLDERS", "文件夹")),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(p.sp(4.0))
                        .child(
                            div()
                                .id("btn-new-custom-folder")
                                .px(p.sp(5.0))
                                .py(p.sp(1.0))
                                .rounded(p.r_sm)
                                .bg(if self.new_folder_open {
                                    p.selected
                                } else {
                                    p.subtle_fill
                                })
                                .text_size(p.sp(10.0))
                                .text_color(if self.new_folder_open {
                                    p.accent
                                } else {
                                    p.text_secondary
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.new_folder_open = !this.new_folder_open;
                                    cx.notify();
                                }))
                                .child(tr(lang, "+ Folder", "+ 文件夹")),
                        )
                        .child(
                            div()
                                .id("btn-mono-folders")
                                .px(p.sp(5.0))
                                .py(p.sp(1.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .text_size(p.sp(10.0))
                                .text_color(p.text_secondary)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.monochrome_folder_icons = !this.monochrome_folder_icons;
                                    this.settings.monochrome_folder_icons =
                                        this.monochrome_folder_icons;
                                    this.persist_settings();
                                    cx.notify();
                                }))
                                .child(if self.monochrome_folder_icons {
                                    tr(lang, "Mono", "单色")
                                } else {
                                    tr(lang, "Color", "彩色")
                                }),
                        ),
                ),
        );

        if self.new_folder_open {
            col = col.child(
                div()
                    .px(p.sp(6.0))
                    .py(p.sp(5.0))
                    .rounded(p.r_md)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .items_center()
                    .gap(p.sp(4.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(p.sp(4.0))
                            .rounded(p.r_sm)
                            .bg(p.list)
                            .child(
                                Input::new(&self.new_folder_input)
                                    .small()
                                    .appearance(false)
                                    .bordered(false),
                            ),
                    )
                    .child(
                        div()
                            .id("btn-create-custom-folder")
                            .px(p.sp(6.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_sm)
                            .bg(p.accent)
                            .text_size(p.sp(10.5))
                            .text_color(p.text_on_accent)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, win, cx| {
                                this.create_custom_folder_from_input(Some(win), cx);
                            }))
                            .child(tr(lang, "Add", "添加")),
                    ),
            );
        }

        let folder_filter_q = self.folder_filter_query.trim().to_ascii_lowercase();
        let shell_weak_side = cx.entity().downgrade();
        for folder in &self.folders {
            if let Some(ref active_aid) = self.active_account_id {
                if &folder.account_id != active_aid {
                    continue;
                }
            }
            let folder_display_label = localized_folder_label(lang, folder.kind, &folder.label);
            if !folder_filter_q.is_empty()
                && !folder_display_label.to_lowercase().contains(&folder_filter_q)
                && !folder.label.to_ascii_lowercase().contains(&folder_filter_q)
                && !folder.id.to_ascii_lowercase().contains(&folder_filter_q)
            {
                continue;
            }
            let active = self.active_folder_id == folder.id;
            let folder_id = folder.id.clone();
            let folder_id_ctx = folder.id.clone();
            let folder_acct_ctx = folder.account_id.clone();
            let folder_label_ctx = folder_display_label;
            let folder_for_drag = folder.clone();
            let folder_for_drop = folder.clone();
            let sw = shell_weak_side.clone();
            let accent = if self.monochrome_folder_icons {
                p.text_tertiary
            } else {
                p.folder_color(folder.kind)
            };
            let drag_ok_bg = p.accent_subtle;
            let drag_ok_border = p.accent;
            let drag_bad_border = p.status_danger;
            let icon_path = folder_icon_path(folder.kind);
            col = col.child(
                div()
                    .id(SharedString::from(format!("folder-{}", folder.id)))
                    .px(p.sp(8.0))
                    .py(p.sp(6.0))
                    .rounded(p.r_md)
                    .bg(if active { p.selected } else { p.sidebar })
                    .border_1()
                    .border_color(gpui::transparent_black())
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .drag_over::<DraggedMessages>(move |style, drag, _, _| {
                        if can_drop_messages_to_folder(&drag.account_ids, &folder_for_drag).is_ok()
                        {
                            style.bg(drag_ok_bg).border_color(drag_ok_border)
                        } else {
                            style.border_color(drag_bad_border)
                        }
                    })
                    .on_drop::<DraggedMessages>(cx.listener(move |this, drag, _, cx| {
                        this.handle_folder_drop(drag, &folder_for_drop, cx);
                    }))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.focus_region = FocusRegion::Sidebar;
                        this.keyboard_focus_visible = false;
                        this.active_folder_id = folder_id.clone();
                        this.server_matched_uids = None;
                        this.reload_messages_from_vault(cx);
                        cx.notify();
                    }))
                    .context_menu(move |menu, _window, _cx| {
                        let sw1 = sw.clone();
                        let sw2 = sw.clone();
                        let sw3 = sw.clone();
                        let fid1 = folder_id_ctx.clone();
                        let aid2 = folder_acct_ctx.clone();
                        let lbl = folder_label_ctx.clone();
                        menu.item(
                            PopupMenuItem::new(if lang.is_zh() {
                                format!("打开 {lbl}")
                            } else {
                                format!("Open {lbl}")
                            })
                            .on_click(
                            move |_, _, cx| {
                                let _ = sw1.update(cx, |this, cx| {
                                    this.focus_region = FocusRegion::Sidebar;
                                    this.keyboard_focus_visible = false;
                                    this.active_folder_id = fid1.clone();
                                    this.server_matched_uids = None;
                                    this.reload_messages_from_vault(cx);
                                    cx.notify();
                                });
                            },
                        ))
                        .item(
                            PopupMenuItem::new(tr(
                                lang,
                                "Sync Account Folder",
                                "同步此账户文件夹",
                            ))
                            .on_click(
                            move |_, _, cx| {
                                let _ = sw2.update(cx, |this, cx| {
                                    this.trigger_account_sync(aid2.clone(), cx);
                                    cx.notify();
                                });
                            },
                        ))
                        .separator()
                        .item(
                            PopupMenuItem::new(tr(
                                lang,
                                "Toggle Monochrome Folder Icons",
                                "切换单色文件夹图标",
                            ))
                            .on_click(
                            move |_, _, cx| {
                                let _ = sw3.update(cx, |this, cx| {
                                    this.monochrome_folder_icons = !this.monochrome_folder_icons;
                                    this.settings.monochrome_folder_icons =
                                        this.monochrome_folder_icons;
                                    this.persist_settings();
                                    cx.notify();
                                });
                            },
                        ))
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(6.0))
                            .when(active, |d| {
                                d.child(
                                    div()
                                        .w(p.sp(3.0))
                                        .h(p.sp(16.0))
                                        .rounded(p.r_pill)
                                        .bg(p.accent),
                                )
                            })
                            .child(lucide_icon(icon_path, p.sp(14.0), accent))
                            .child(
                                div()
                                    .text_size(p.sp(12.5))
                                    .text_color(if active { p.accent } else { p.text_primary })
                                    .child(localized_folder_label(lang, folder.kind, &folder.label)),
                            ),
                    )
                    .when(folder.unread_count > 0, |d| {
                        d.child(
                            div()
                                .px(p.sp(6.0))
                                .py(p.sp(1.0))
                                .rounded(p.r_pill)
                                .bg(p.accent_subtle)
                                .text_size(p.sp(10.5))
                                .text_color(p.accent)
                                .child(folder.unread_count.to_string()),
                        )
                    })
                    .when(folder.kind == FolderKind::Custom, |d| {
                        let del_fid = folder.id.clone();
                        let confirming_del = self.pending_delete_folder_id.as_deref()
                            == Some(folder.id.as_str());
                        let (dang_bg, dang_fg, dang_bdr) = p.badge_colors(BadgeTone::Danger);
                        d.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(p.sp(3.0))
                                .when(!confirming_del, |b| {
                                    let fid_req = del_fid.clone();
                                    b.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "btn-del-folder-{}",
                                                folder.id
                                            )))
                                            .px(p.sp(4.0))
                                            .py(p.sp(1.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(p.sp(10.0))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.pending_delete_folder_id =
                                                    Some(fid_req.clone());
                                                cx.notify();
                                                cx.stop_propagation();
                                            }))
                                            .child("×"),
                                    )
                                })
                                .when(confirming_del, |b| {
                                    let fid_ok = del_fid.clone();
                                    b.child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "btn-del-folder-ok-{}",
                                                folder.id
                                            )))
                                            .px(p.sp(5.0))
                                            .py(p.sp(1.0))
                                            .rounded(p.r_sm)
                                            .bg(dang_bg)
                                            .border_1()
                                            .border_color(dang_bdr)
                                            .text_size(p.sp(9.5))
                                            .text_color(dang_fg)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.confirm_delete_custom_folder(
                                                    fid_ok.clone(),
                                                    cx,
                                                );
                                                cx.stop_propagation();
                                            }))
                                            .child(tr(lang, "→ Archive", "→ 归档")),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "btn-del-folder-cancel-{}",
                                                folder.id
                                            )))
                                            .px(p.sp(4.0))
                                            .py(p.sp(1.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(p.sp(9.5))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.pending_delete_folder_id = None;
                                                cx.notify();
                                                cx.stop_propagation();
                                            }))
                                            .child(tr(lang, "No", "取消")),
                                    )
                                }),
                        )
                    }),
            );
        }

        let tag_items: Vec<(String, usize)> = collect_sidebar_tags(&self.messages)
            .into_iter()
            .filter(|(t, _)| {
                folder_filter_q.is_empty() || t.to_ascii_lowercase().contains(&folder_filter_q)
            })
            .collect();
        if !tag_items.is_empty() {
            col = col.child(
                div()
                    .id("sidebar-tags-header")
                    .pt(p.sp(6.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.tags_expanded = !this.tags_expanded;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(4.0))
                            .child(lucide_icon(
                                if self.tags_expanded {
                                    ICON_CHEVRON_DOWN
                                } else {
                                    ICON_CHEVRON_UP
                                },
                                p.sp(12.0),
                                p.text_tertiary,
                            ))
                            .child(
                                div()
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_tertiary)
                                    .child(tr(lang, "TAGS", "标签")),
                            ),
                    )
                    .when(self.active_tag_filter.is_some(), |d| {
                        d.child(
                            div()
                                .id("btn-clear-tag-filter")
                                .px(p.sp(5.0))
                                .py(p.sp(1.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .text_size(p.sp(10.0))
                                .text_color(p.accent)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_tag_filter = None;
                                    cx.notify();
                                    cx.stop_propagation();
                                }))
                                .child(tr(lang, "All", "全部")),
                        )
                    }),
            );
            if self.tags_expanded {
                for (tag_name, tag_count) in tag_items {
                    let is_active = self.active_tag_filter.as_deref() == Some(tag_name.as_str());
                    let tag_toggle = tag_name.clone();
                    col = col.child(
                        div()
                            .id(SharedString::from(format!("tag-{}", tag_name)))
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(if is_active { p.selected } else { p.sidebar })
                            .flex()
                            .items_center()
                            .justify_between()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.active_tag_filter.as_deref() == Some(tag_toggle.as_str()) {
                                    this.active_tag_filter = None;
                                } else {
                                    this.active_tag_filter = Some(tag_toggle.clone());
                                }
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(6.0))
                                    .child(div().size(p.sp(6.0)).rounded(p.r_pill).bg(p.accent))
                                    .child(
                                        div()
                                            .text_size(p.sp(12.0))
                                            .text_color(if is_active {
                                                p.accent
                                            } else {
                                                p.text_primary
                                            })
                                            .child(tag_name),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_tertiary)
                                    .child(tag_count.to_string()),
                            ),
                    );
                }
            }
        }

        let scroll_box = div()
            .id("sidebar-scroll")
            .overflow_y_scroll()
            .track_scroll(&self.sidebar_scroll_handle)
            .w_full()
            .h_full()
            .bg(p.sidebar)
            .border_r_1()
            .when(
                self.keyboard_focus_visible && self.focus_region == FocusRegion::Sidebar,
                |d| d.border_l_2().border_color(p.accent),
            )
            .when(
                !(self.keyboard_focus_visible && self.focus_region == FocusRegion::Sidebar),
                |d| d.border_color(p.border_subtle),
            )
            .child(col);

        div()
            .relative()
            .w_full()
            .h_full()
            .child(scroll_box)
            .child(
                gpui_component::scroll::Scrollbar::vertical(&self.sidebar_scroll_handle),
            )
    }
}
