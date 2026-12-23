//! Local SQLCipher-encrypted Contacts workspace (`ui_design_plan_v1.1.md` §5.8.4).
//! Alphabetically grouped flat rows, profile-card inspector with large avatar,
//! encryption key status indicator, and vCard `.vcf` import/export.
//! Zero remote avatar fetching, zero raw hex colors, zero hardcoded numeric corner radii.

use crate::icons::{
    ICON_BUILDING, ICON_DOWNLOAD, ICON_FOLDER_INPUT, ICON_LOCK, ICON_MAIL, ICON_PHONE, ICON_PLUS,
    ICON_SEARCH, ICON_STAR, ICON_TAG, ICON_TRASH_2, ICON_USERS, lucide_icon,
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
use mail_core::domain::{ContactRecord, UiLanguage};
use mail_core::presentation::{BadgeTone, tr};
use std::collections::HashSet;
use std::path::PathBuf;

fn avatar_initials(name: &str, email: &str) -> String {
    let base = if name.trim().is_empty() {
        email.trim()
    } else {
        name.trim()
    };
    let chars: Vec<char> = base.chars().collect();
    if chars.is_empty() {
        return "?".to_owned();
    }
    if chars[0].is_ascii() {
        chars.iter().take(2).collect::<String>().to_ascii_uppercase()
    } else {
        chars[0].to_string()
    }
}

fn email_color_index(email: &str) -> usize {
    let mut h: u64 = 5381;
    for b in email.trim().to_ascii_lowercase().bytes() {
        h = h.wrapping_mul(33).wrapping_add(u64::from(b));
    }
    h as usize
}

fn group_initial(c: &ContactRecord) -> char {
    let src = if c.display_name.trim().is_empty() {
        c.email.trim()
    } else {
        c.display_name.trim()
    };
    match src.chars().next() {
        Some(ch) if ch.is_ascii_alphabetic() => ch.to_ascii_uppercase(),
        _ => '#',
    }
}

pub struct ContactsViewParams<'a> {
    pub lang: UiLanguage,
    pub starred_only: bool,
    pub contacts: &'a [ContactRecord],
    pub selected_ids: &'a HashSet<String>,
    pub pending_batch_delete: bool,
    pub editing_id: Option<&'a str>,
    pub starred: bool,
    pub local_avatar_path: Option<&'a str>,
    pub key_status_note: Option<&'a str>,
    pub key_has_any: bool,
    pub note: Option<&'a (BadgeTone, String)>,
    pub search_input: &'a Entity<InputState>,
    pub name_input: &'a Entity<InputState>,
    pub email_input: &'a Entity<InputState>,
    pub phone_input: &'a Entity<InputState>,
    pub org_input: &'a Entity<InputState>,
    pub group_input: &'a Entity<InputState>,
    pub notes_input: &'a Entity<InputState>,
    pub list_scroll_handle: &'a ScrollHandle,
    pub inspector_scroll_handle: &'a ScrollHandle,
}

#[allow(clippy::too_many_arguments)]
pub fn render_contacts_view<V: 'static>(
    params: ContactsViewParams<'_>,
    p: &TmailPalette,
    on_set_starred_filter: impl Fn(&mut V, bool, &mut Context<V>) + 'static + Clone,
    on_new_contact: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_select_contact: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_toggle_select: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_select_all: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_clear_selection: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_batch_compose: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_batch_export_vcf: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_request_batch_delete: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_confirm_batch_delete: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_cancel_batch_delete: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_starred: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_pick_avatar: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_clear_avatar: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_save_contact: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_delete_contact: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_compose_to: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_import_vcf: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_export_vcf: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_seed_senders: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    cx: &mut Context<V>,
) -> AnyElement {
    let lang = params.lang;
    let hover_bg = p.hover_fill;

    let on_flt_all = on_set_starred_filter.clone();
    let on_flt_star = on_set_starred_filter;
    let on_new_tb = on_new_contact.clone();
    let on_seed_tb = on_seed_senders.clone();

    let filter_seg = pim_ui::segmented_track(p)
        .child(
            pim_ui::segment_item(
                p,
                "cnt-flt-all",
                tr(lang, "All", "全部"),
                !params.starred_only,
            )
            .on_click(cx.listener(move |this, _, _, cx| on_flt_all(this, false, cx))),
        )
        .child(
            pim_ui::segment_item(
                p,
                "cnt-flt-star",
                tr(lang, "Starred", "星标"),
                params.starred_only,
            )
            .on_click(cx.listener(move |this, _, _, cx| on_flt_star(this, true, cx))),
        );

    let toolbar = pim_ui::toolbar(p)
        .child(
            div()
                .flex()
                .items_center()
                .gap(p.sp(10.0))
                .min_w_0()
                .child(pim_ui::toolbar_title(
                    p,
                    ICON_USERS,
                    tr(lang, "Contacts", "联系人"),
                ))
                .child(pim_ui::count_chip(p, params.contacts.len(), false))
                .child(
                    div().w(p.sp(240.0)).child(pim_ui::input_box(
                        p,
                        "cnt-search-box",
                        Some(ICON_SEARCH),
                        Input::new(params.search_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    )),
                )
                .child(filter_seg),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(p.sp(6.0))
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cnt-seed",
                        Some(ICON_MAIL),
                        Some(tr(lang, "From Senders", "从邮件导入").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_seed_tb(this, cx))),
                )
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cnt-import",
                        Some(ICON_FOLDER_INPUT),
                        Some(tr(lang, "Import .vcf", "导入 .vcf").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_import_vcf(this, cx))),
                )
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cnt-export",
                        Some(ICON_DOWNLOAD),
                        Some(tr(lang, "Export .vcf", "导出 .vcf").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_export_vcf(this, cx))),
                )
                .child(
                    pim_ui::primary_button(
                        p,
                        "cnt-new",
                        Some(ICON_PLUS),
                        tr(lang, "New Contact", "新建联系人"),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_new_tb(this, cx))),
                ),
        );

    let selected_count = params.selected_ids.len();
    let all_visible_selected = !params.contacts.is_empty()
        && params
            .contacts
            .iter()
            .all(|c| params.selected_ids.contains(&c.id));

    let batch_bar = if selected_count > 0 {
        let count_text = if lang.is_zh() {
            format!("已选 {selected_count} 位联系人")
        } else {
            format!("{selected_count} selected")
        };
        let confirm_text = if lang.is_zh() {
            format!("确认删除这 {selected_count} 位？")
        } else {
            format!("Delete {selected_count} contact(s)?")
        };
        let mut bar = div()
            .w_full()
            .h(p.sp(40.0))
            .flex_shrink_0()
            .px(p.sp(16.0))
            .bg(p.selected)
            .border_b_1()
            .border_color(p.border_subtle)
            .flex()
            .items_center()
            .justify_between()
            .gap(p.sp(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .text_size(p.sp(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.accent)
                            .child(count_text),
                    )
                    .when(!all_visible_selected, |d| {
                        d.child(
                            pim_ui::ghost_button(
                                p,
                                "cnt-sel-all",
                                None,
                                Some(tr(lang, "Select All", "全选").into()),
                                false,
                            )
                            .on_click(
                                cx.listener(move |this, _, _, cx| on_select_all(this, cx)),
                            ),
                        )
                    })
                    .child(
                        pim_ui::ghost_button(
                            p,
                            "cnt-sel-clear",
                            None,
                            Some(tr(lang, "Clear", "取消选择").into()),
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| on_clear_selection(this, cx))),
                    ),
            );

        let mut right = div().flex().items_center().gap(p.sp(6.0));
        if params.pending_batch_delete {
            let (_, dfg, _) = p.badge_colors(BadgeTone::Danger);
            right = right
                .child(
                    div()
                        .text_size(p.sp(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(dfg)
                        .child(confirm_text),
                )
                .child(
                    pim_ui::danger_button(
                        p,
                        "cnt-batch-del-confirm",
                        Some(ICON_TRASH_2),
                        tr(lang, "Confirm Delete", "确认删除"),
                    )
                    .on_click(
                        cx.listener(move |this, _, _, cx| on_confirm_batch_delete(this, cx)),
                    ),
                )
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cnt-batch-del-cancel",
                        None,
                        Some(tr(lang, "Cancel", "取消").into()),
                        false,
                    )
                    .on_click(
                        cx.listener(move |this, _, _, cx| on_cancel_batch_delete(this, cx)),
                    ),
                );
        } else {
            right = right
                .child(
                    pim_ui::primary_button(
                        p,
                        "cnt-batch-compose",
                        Some(ICON_MAIL),
                        tr(lang, "Send Email", "发送邮件"),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_batch_compose(this, cx))),
                )
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cnt-batch-export",
                        Some(ICON_DOWNLOAD),
                        Some(tr(lang, "Export .vcf", "导出选中 .vcf").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_batch_export_vcf(this, cx))),
                )
                .child(
                    pim_ui::danger_button(
                        p,
                        "cnt-batch-del",
                        Some(ICON_TRASH_2),
                        tr(lang, "Delete", "批量删除"),
                    )
                    .on_click(
                        cx.listener(move |this, _, _, cx| on_request_batch_delete(this, cx)),
                    ),
                );
        }
        bar = bar.child(right);
        Some(bar)
    } else {
        None
    };

    // Main contact list with A-Z / # alphabetical group headers and flat rows (§5.8.4)
    let mut list_inner = div()
        .id("contacts-list-scroll")
        .overflow_y_scroll()
        .track_scroll(params.list_scroll_handle)
        .size_full()
        .py(p.sp(8.0))
        .pr(p.sp(14.0))
        .flex()
        .flex_col();

    if params.contacts.is_empty() {
        list_inner = list_inner.child(
            pim_ui::empty_state(
                p,
                ICON_USERS,
                if params.starred_only {
                    tr(lang, "No starred contacts", "暂无星标联系人")
                } else {
                    tr(lang, "Your address book is empty", "通讯录暂无联系人")
                },
                tr(
                    lang,
                    "Add contacts manually, import existing email senders, or load a standard .vcf file.",
                    "可手动新建联系人、从本地历史邮件导入发件人，或导入标准 .vcf 名片文件。",
                ),
            )
            .child(
                div()
                    .pt(p.sp(6.0))
                    .flex()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        pim_ui::primary_button(
                            p,
                            "cnt-empty-new",
                            Some(ICON_PLUS),
                            tr(lang, "New Contact", "新建联系人"),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| on_new_contact(this, cx))),
                    )
                    .child(
                        pim_ui::ghost_button(
                            p,
                            "cnt-empty-seed",
                            Some(ICON_MAIL),
                            Some(tr(lang, "From Senders", "从邮件导入").into()),
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| on_seed_senders(this, cx))),
                    ),
            ),
        );
    } else {
        let mut last_group: Option<char> = None;
        for (idx, c) in params.contacts.iter().enumerate() {
            let grp = group_initial(c);
            if last_group != Some(grp) {
                last_group = Some(grp);
                list_inner = list_inner.child(
                    div()
                        .h(p.sp(28.0))
                        .px(p.sp(18.0))
                        .pt(p.sp(6.0))
                        .flex()
                        .items_center()
                        .child(pim_ui::caption(p, grp.to_string())),
                );
            }

            let cid = c.id.clone();
            let cid_chk = c.id.clone();
            let on_sel = on_select_contact.clone();
            let on_tog = on_toggle_select.clone();
            let is_sel = params.editing_id == Some(c.id.as_str());
            let is_checked = params.selected_ids.contains(&c.id);
            let av_bg = p.account_color(email_color_index(&c.email));
            let avatar_path = c
                .local_avatar_path
                .as_deref()
                .map(PathBuf::from)
                .filter(|pb| pb.exists());
            let avatar_el = pim_ui::avatar(
                p,
                36.0,
                avatar_initials(&c.display_name, &c.email),
                av_bg,
                avatar_path,
            );

            let checkbox = div()
                .id(("cnt-chk", idx))
                .w(p.sp(18.0))
                .h(p.sp(18.0))
                .flex_shrink_0()
                .rounded(p.r_sm)
                .border_1()
                .border_color(if is_checked { p.accent } else { p.border_strong })
                .bg(if is_checked { p.accent } else { p.raised })
                .flex()
                .items_center()
                .justify_center()
                .text_size(p.sp(11.0))
                .font_weight(FontWeight::BOLD)
                .text_color(p.text_on_accent)
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    on_tog(this, cid_chk.clone(), cx);
                }))
                .child(if is_checked { "✓" } else { "" });

            list_inner = list_inner.child(
                div()
                    .id(("cnt-row", idx))
                    .mx(p.sp(8.0))
                    .px(p.sp(12.0))
                    .h(p.sp(56.0))
                    .rounded(p.r_md)
                    .when(is_sel, |d| d.bg(p.selected))
                    .when(!is_sel && is_checked, |d| {
                        d.bg(pim_ui::tint(p.accent, 0.08))
                            .border_b_1()
                            .border_color(p.border_subtle)
                    })
                    .when(!is_sel && !is_checked, |d| {
                        d.border_b_1()
                            .border_color(p.border_subtle)
                            .hover(move |s| s.bg(hover_bg))
                    })
                    .flex()
                    .items_center()
                    .gap(p.sp(10.0))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| on_sel(this, cid.clone(), cx)))
                    .child(checkbox)
                    .child(avatar_el)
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
                                    .text_size(p.sp(13.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if is_sel { p.accent } else { p.text_primary })
                                    .child(c.display_name.clone()),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_secondary)
                                    .child(c.email.clone()),
                            ),
                    )
                    .when(!c.organization.trim().is_empty(), |d| {
                        d.child(
                            div()
                                .max_w(p.sp(140.0))
                                .truncate()
                                .text_size(p.sp(11.0))
                                .text_color(p.text_tertiary)
                                .child(c.organization.clone()),
                        )
                    })
                    .when(c.starred, |d| {
                        d.child(lucide_icon(ICON_STAR, p.sp(14.0), p.status_warning))
                    }),
            );
        }
    }

    let list_panel = div()
        .relative()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(p.list)
        .child(list_inner)
        .child(Scrollbar::vertical(params.list_scroll_handle));

    // Right 340 px scrollable inspector with profile header card (§5.8.4)
    let cur_name = params.name_input.read(cx).value().trim().to_owned();
    let cur_email = params.email_input.read(cx).value().trim().to_owned();
    let heading_name = if !cur_name.is_empty() {
        cur_name.clone()
    } else if !cur_email.is_empty() {
        cur_email.clone()
    } else if params.editing_id.is_some() {
        tr(lang, "Edit Contact", "编辑联系人").to_owned()
    } else {
        tr(lang, "New Contact", "新建联系人").to_owned()
    };
    let avatar_preview = params
        .local_avatar_path
        .map(PathBuf::from)
        .filter(|pb| pb.exists());
    let profile_bg = if cur_email.is_empty() {
        p.accent
    } else {
        p.account_color(email_color_index(&cur_email))
    };

    let profile_card = div()
        .w_full()
        .p(p.sp(16.0))
        .rounded(p.r_lg)
        .bg(p.raised)
        .border_1()
        .border_color(p.border_subtle)
        .flex()
        .flex_col()
        .items_center()
        .gap(p.sp(8.0))
        .child(pim_ui::avatar(
            p,
            64.0,
            avatar_initials(&cur_name, &cur_email),
            profile_bg,
            avatar_preview,
        ))
        .child(
            div()
                .max_w_full()
                .truncate()
                .text_size(p.sp(15.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_primary)
                .child(heading_name),
        )
        .when(!cur_email.is_empty(), |d| {
            d.child(
                div()
                    .max_w_full()
                    .truncate()
                    .text_size(p.sp(12.0))
                    .text_color(p.text_secondary)
                    .child(cur_email.clone()),
            )
        })
        .child(
            div()
                .pt(p.sp(4.0))
                .flex()
                .flex_wrap()
                .items_center()
                .justify_center()
                .gap(p.sp(6.0))
                .when(!cur_email.is_empty(), |d| {
                    let to_addr = cur_email.clone();
                    d.child(
                        pim_ui::primary_button(
                            p,
                            "cnt-compose",
                            Some(ICON_MAIL),
                            tr(lang, "Send Email", "发送邮件"),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            on_compose_to(this, to_addr.clone(), cx)
                        })),
                    )
                })
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cnt-star-toggle",
                        Some(ICON_STAR),
                        Some(
                            if params.starred {
                                tr(lang, "Starred", "已星标")
                            } else {
                                tr(lang, "Star", "星标")
                            }
                            .into(),
                        ),
                        params.starred,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_toggle_starred(this, cx))),
                )
                .child(
                    pim_ui::ghost_button(
                        p,
                        "cnt-pick-av",
                        None,
                        Some(tr(lang, "Avatar…", "更换头像…").into()),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| on_pick_avatar(this, cx))),
                )
                .when(params.local_avatar_path.is_some(), |d| {
                    d.child(
                        pim_ui::ghost_button(
                            p,
                            "cnt-clr-av",
                            None,
                            Some(tr(lang, "Clear", "清除").into()),
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| on_clear_avatar(this, cx))),
                    )
                }),
        );

    let key_banner = params.key_status_note.map(|ks| {
        let tone = if params.key_has_any {
            BadgeTone::Success
        } else {
            BadgeTone::Neutral
        };
        let (kbg, kfg, kbdr) = p.badge_colors(tone);
        div()
            .w_full()
            .px(p.sp(10.0))
            .py(p.sp(7.0))
            .rounded(p.r_md)
            .bg(kbg)
            .border_1()
            .border_color(kbdr)
            .flex()
            .items_center()
            .gap(p.sp(6.0))
            .text_size(p.sp(11.5))
            .text_color(kfg)
            .child(lucide_icon(ICON_LOCK, p.sp(13.0), kfg))
            .child(ks.to_owned())
    });

    let basic_card = pim_ui::section_card(p, tr(lang, "BASIC INFO", "基本信息"))
        .child(pim_ui::field(
            p,
            tr(lang, "Display name", "姓名 / 显示名"),
            pim_ui::input_box(
                p,
                "cnt-in-name",
                None,
                Input::new(params.name_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(pim_ui::field(
            p,
            tr(lang, "Email", "电子邮箱"),
            pim_ui::input_box(
                p,
                "cnt-in-email",
                Some(ICON_MAIL),
                Input::new(params.email_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ));

    let details_card = pim_ui::section_card(p, tr(lang, "DETAILS", "联系方式"))
        .child(pim_ui::field(
            p,
            tr(lang, "Phone", "电话"),
            pim_ui::input_box(
                p,
                "cnt-in-phone",
                Some(ICON_PHONE),
                Input::new(params.phone_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(pim_ui::field(
            p,
            tr(lang, "Organization", "公司 / 组织"),
            pim_ui::input_box(
                p,
                "cnt-in-org",
                Some(ICON_BUILDING),
                Input::new(params.org_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ))
        .child(pim_ui::field(
            p,
            tr(lang, "Group", "分组"),
            pim_ui::input_box(
                p,
                "cnt-in-grp",
                Some(ICON_TAG),
                Input::new(params.group_input)
                    .small()
                    .appearance(false)
                    .bordered(false)
                    .into_any_element(),
            ),
        ));

    let notes_card = pim_ui::section_card(p, tr(lang, "NOTES", "备注")).child(pim_ui::input_box(
        p,
        "cnt-in-notes",
        None,
        Input::new(params.notes_input)
            .small()
            .appearance(false)
            .bordered(false)
            .into_any_element(),
    ));

    let actions = pim_ui::action_bar(p)
        .child(
            pim_ui::primary_button(p, "cnt-save", None, tr(lang, "Save Contact", "保存联系人"))
                .on_click(cx.listener(move |this, _, _, cx| on_save_contact(this, cx))),
        )
        .child(div().flex_1())
        .when_some(params.editing_id.map(str::to_owned), |d, del_id| {
            d.child(
                pim_ui::danger_button(
                    p,
                    "cnt-del",
                    Some(ICON_TRASH_2),
                    tr(lang, "Delete", "删除"),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    on_delete_contact(this, del_id.clone(), cx)
                })),
            )
        });

    let mut inspector_col = div()
        .child(profile_card)
        .when_some(key_banner, |d, b| d.child(b))
        .child(basic_card)
        .child(details_card)
        .child(notes_card)
        .child(actions);
    if let Some((tone, note)) = params.note {
        inspector_col = inspector_col.child(pim_ui::note_banner(p, *tone, note.clone()));
    }
    let editor_panel = pim_ui::inspector(
        p,
        "cnt-editor-scroll",
        params.inspector_scroll_handle,
        inspector_col,
    );

    div()
        .flex_1()
        .min_w_0()
        .h_full()
        .bg(p.list)
        .flex()
        .flex_col()
        .child(toolbar)
        .when_some(batch_bar, |d, b| d.child(b))
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .child(list_panel)
                .child(editor_panel),
        )
        .into_any_element()
}
