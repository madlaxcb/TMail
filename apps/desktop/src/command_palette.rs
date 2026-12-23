//! `Ctrl+K` Command Palette (`ui_design_plan_v1.1.md` §8.2) matching actions,
//! folders, accounts, and cached local email subjects without any network egress.

use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Entity, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState};
use mail_core::domain::{AccountRecord, FolderRecord, MessageRecord, ShortcutScheme, UiLanguage};
use mail_core::presentation::{ActionId, localized_folder_label, shortcut_label_for, tr};

#[derive(Clone, PartialEq, Eq)]
pub enum PaletteCommandKind {
    NewEmail,
    Reply,
    ReplyAll,
    Forward,
    Archive,
    Delete,
    TogglePlainHtml,
    ToggleTheme,
    ExportEml,
    OpenSecurityCenter,
    OpenSettings,
    SwitchCalendar,
    SwitchTasks,
    SwitchContacts,
    OpenGallery,
    OpenAbout,
    CreateTaskFromMessage,
    CreateEventFromMessage,
    AddContactFromMessage,
    ReclaimMemory,
    LockVault,
    SwitchFolder(String),
    SwitchAccount(Option<String>),
    SelectMessage(String),
}

#[derive(Clone)]
pub struct PaletteItem {
    pub title: String,
    pub subtitle: String,
    pub shortcut_hint: String,
    pub kind: PaletteCommandKind,
}

#[derive(Clone, Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub selected_idx: usize,
}

pub fn build_filtered_palette_items(
    query: &str,
    scheme: ShortcutScheme,
    lang: UiLanguage,
    folders: &[FolderRecord],
    accounts: &[AccountRecord],
    messages: &[MessageRecord],
) -> Vec<PaletteItem> {
    let mut items = vec![
        PaletteItem {
            title: tr(lang, "New Email", "写新邮件").to_owned(),
            subtitle: tr(
                lang,
                "Open encrypted Markdown / Plain Text composer",
                "打开加密 Markdown / 纯文本写信编辑器",
            )
            .to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::NewEmail).to_owned(),
            kind: PaletteCommandKind::NewEmail,
        },
        PaletteItem {
            title: tr(lang, "Reply to Selected Message", "回复当前邮件").to_owned(),
            subtitle: tr(
                lang,
                "Quote Stage 1 text safely with Markdown escaping",
                "安全引用第一阶段纯文本并进行 Markdown 转义",
            )
            .to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::Reply).to_owned(),
            kind: PaletteCommandKind::Reply,
        },
        PaletteItem {
            title: tr(lang, "Reply All", "回复全部").to_owned(),
            subtitle: tr(lang, "Reply to sender and recipients", "回复发件人及所有收件人").to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::ReplyAll).to_owned(),
            kind: PaletteCommandKind::ReplyAll,
        },
        PaletteItem {
            title: tr(lang, "Forward Selected Message", "转发当前邮件").to_owned(),
            subtitle: tr(
                lang,
                "Forward safe body & verified attachments",
                "转发安全正文与已校验附件",
            )
            .to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::Forward).to_owned(),
            kind: PaletteCommandKind::Forward,
        },
        PaletteItem {
            title: tr(lang, "Archive Selected Message", "归档当前邮件").to_owned(),
            subtitle: tr(lang, "Move to Archive (undo Toast)", "移至归档（支持撤销提示）").to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::Archive).to_owned(),
            kind: PaletteCommandKind::Archive,
        },
        PaletteItem {
            title: tr(lang, "Delete Selected Message", "删除当前邮件").to_owned(),
            subtitle: tr(lang, "Move to Trash (undo Toast)", "移至废纸篓（支持撤销提示）").to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::Delete).to_owned(),
            kind: PaletteCommandKind::Delete,
        },
        PaletteItem {
            title: tr(
                lang,
                "Toggle Plain Text / HTML View",
                "切换纯文本 / HTML 视图",
            )
            .to_owned(),
            subtitle: tr(lang, "Switch reader view mode", "切换阅读窗格显示模式").to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::TogglePlainHtml).to_owned(),
            kind: PaletteCommandKind::TogglePlainHtml,
        },
        PaletteItem {
            title: tr(lang, "Toggle Light / Dark Theme", "切换浅色 / 深色主题").to_owned(),
            subtitle: tr(
                lang,
                "Preserve light paper card for HTML body",
                "为 HTML 正文保留浅色纸面卡片",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::ToggleTheme,
        },
        PaletteItem {
            title: tr(lang, "Export Message as .eml", "导出邮件为 .eml").to_owned(),
            subtitle: tr(
                lang,
                "Save decrypted RFC 5322 email into local export folder",
                "将解密后的 RFC 5322 邮件保存到本地目录",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::ExportEml,
        },
        PaletteItem {
            title: tr(lang, "Open Security Center", "打开安全中心").to_owned(),
            subtitle: tr(
                lang,
                "Quarantine, Egress Ledger, Whitelists & AV/Sandbox",
                "隔离区、外联账本、白名单与杀毒/沙箱",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::OpenSecurityCenter,
        },
        PaletteItem {
            title: tr(lang, "Open Settings", "打开设置").to_owned(),
            subtitle: tr(
                lang,
                "Appearance, corners, shortcuts, privacy & memory",
                "外观、语言、圆角、快捷键、隐私与内存",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::OpenSettings,
        },
        PaletteItem {
            title: tr(lang, "Switch to Calendar", "切换到日历").to_owned(),
            subtitle: tr(lang, "Encrypted local month calendar & .ics I/O", "本地加密月历与 .ics 导入导出").to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::SwitchCalendar).to_owned(),
            kind: PaletteCommandKind::SwitchCalendar,
        },
        PaletteItem {
            title: tr(lang, "Switch to Tasks", "切换到任务待办").to_owned(),
            subtitle: tr(lang, "Encrypted local tasks & reminders", "本地加密任务清单与到期提醒").to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::SwitchTasks).to_owned(),
            kind: PaletteCommandKind::SwitchTasks,
        },
        PaletteItem {
            title: tr(lang, "Switch to Contacts", "切换到联系人").to_owned(),
            subtitle: tr(lang, "Encrypted local address book & .vcf I/O", "本地加密通讯录与 .vcf 导入导出").to_owned(),
            shortcut_hint: shortcut_label_for(scheme, ActionId::SwitchContacts).to_owned(),
            kind: PaletteCommandKind::SwitchContacts,
        },
        PaletteItem {
            title: tr(lang, "Create Task from Selected Email", "将当前邮件转为待办").to_owned(),
            subtitle: tr(lang, "Link task directly back to source email", "创建关联原邮件的本地待办任务").to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::CreateTaskFromMessage,
        },
        PaletteItem {
            title: tr(lang, "Create Event from Selected Email", "将当前邮件转为日程").to_owned(),
            subtitle: tr(lang, "Add calendar event linked to source email", "创建关联原邮件的本地日程").to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::CreateEventFromMessage,
        },
        PaletteItem {
            title: tr(lang, "Add Sender to Contacts", "添加发件人为联系人").to_owned(),
            subtitle: tr(lang, "Add sender address into encrypted address book", "将发件人存入本地加密通讯录").to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::AddContactFromMessage,
        },
        PaletteItem {
            title: tr(lang, "Open Component Gallery", "打开组件库预览").to_owned(),
            subtitle: tr(lang, "Internal UI design system preview (--gallery)", "内部 UI 设计系统组件预览（--gallery）").to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::OpenGallery,
        },
        PaletteItem {
            title: tr(lang, "About Tmail", "关于 Tmail").to_owned(),
            subtitle: tr(
                lang,
                "Version, build sequence, security architecture & licenses",
                "版本号、构建序号、安全架构与开源许可",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::OpenAbout,
        },
        PaletteItem {
            title: tr(lang, "Reclaim Idle Memory Now", "立即回收空闲内存").to_owned(),
            subtitle: tr(
                lang,
                "Shrink SQLite cache + malloc_trim / HeapOptimizeResources",
                "收缩 SQLite 缓存并触发系统内存回收",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::ReclaimMemory,
        },
        PaletteItem {
            title: tr(
                lang,
                "Lock Vault Now (Zeroize Keys)",
                "立即锁定保险库（清零密钥）",
            )
            .to_owned(),
            subtitle: tr(
                lang,
                "Require Master Password gate & drop active SQLCipher session",
                "销毁当前 SQLCipher 会话并返回主密码解锁门禁",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::LockVault,
        },
    ];

    items.push(PaletteItem {
        title: tr(
            lang,
            "Account: All Accounts (Unified View)",
            "账户：全部账户（统一视图）",
        )
        .to_owned(),
        subtitle: tr(
            lang,
            "Show messages across all encrypted accounts",
            "显示所有加密账户中的邮件",
        )
        .to_owned(),
        shortcut_hint: String::new(),
        kind: PaletteCommandKind::SwitchAccount(None),
    });
    for acct in accounts {
        items.push(PaletteItem {
            title: format!(
                "{}: {} <{}>",
                tr(lang, "Account", "账户"),
                acct.label,
                acct.email
            ),
            subtitle: tr(
                lang,
                "Switch active folder filter to this account",
                "将当前文件夹筛选切换至此账户",
            )
            .to_owned(),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::SwitchAccount(Some(acct.id.clone())),
        });
    }
    for f in folders {
        let flabel = localized_folder_label(lang, f.kind, &f.label);
        items.push(PaletteItem {
            title: format!("{}: {} ({})", tr(lang, "Folder", "文件夹"), flabel, f.total_count),
            subtitle: format!("{} `{}`", tr(lang, "Open", "打开"), f.remote_name),
            shortcut_hint: String::new(),
            kind: PaletteCommandKind::SwitchFolder(f.id.clone()),
        });
    }
    for m in messages.iter().take(12) {
        items.push(PaletteItem {
            title: format!("{}: {}", tr(lang, "Mail", "邮件"), m.subject),
            subtitle: format!(
                "{} {} <{}>",
                tr(lang, "From", "来自"),
                m.sender_name,
                m.sender_address
            ),
            shortcut_hint: m.time_label.clone(),
            kind: PaletteCommandKind::SelectMessage(m.id.clone()),
        });
    }

    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return items.into_iter().take(14).collect();
    }
    items
        .into_iter()
        .filter(|it| {
            it.title.to_ascii_lowercase().contains(&q)
                || it.subtitle.to_ascii_lowercase().contains(&q)
        })
        .take(14)
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub fn render_command_palette<V: 'static>(
    state: &CommandPaletteState,
    lang: UiLanguage,
    query_input: &Entity<InputState>,
    items: &[PaletteItem],
    p: &TmailPalette,
    on_close: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_select: impl Fn(&mut V, PaletteCommandKind, &mut Context<V>) + 'static + Clone,
    cx: &mut Context<V>,
) -> AnyElement {
    let cb_close = on_close.clone();
    let mut list = div().flex().flex_col().gap(px(4.0));
    if items.is_empty() {
        list = list.child(
            div()
                .p(px(10.0))
                .text_size(px(12.0))
                .text_color(p.text_secondary)
                .child(tr(
                    lang,
                    "No matching commands, folders, or local email subjects.",
                    "未找到匹配的命令、文件夹或本地邮件主题。",
                )),
        );
    } else {
        for (idx, item) in items.iter().enumerate() {
            let active = idx == state.selected_idx;
            let kind = item.kind.clone();
            let cb_sel = on_select.clone();
            let row_id = SharedString::from(format!("cmd-pal-item-{idx}"));
            list = list.child(
                div()
                    .id(row_id)
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(p.r_md)
                    .bg(if active { p.selected } else { p.raised })
                    .border_1()
                    .border_color(if active { p.accent } else { p.border_subtle })
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| cb_sel(this, kind.clone(), cx)))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(1.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(if active { p.accent } else { p.text_primary })
                                    .child(item.title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(p.text_secondary)
                                    .child(item.subtitle.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(p.text_tertiary)
                            .child(item.shortcut_hint.clone()),
                    ),
            );
        }
    }

    let on_dismiss = on_close.clone();
    div()
        .id("cmd-pal-backdrop")
        .absolute()
        .inset_0()
        .occlude()
        .bg(gpui::hsla(0.0, 0.0, 0.0, 0.28))
        .pt(px(48.0))
        .flex()
        .items_start()
        .justify_center()
        .on_click(cx.listener(move |this, _, _, cx| {
            on_dismiss(this, cx);
            cx.stop_propagation();
        }))
        .child(
            div()
                .id("cmd-pal-card")
                .occlude()
                .w(px(600.0))
                .p(px(14.0))
                .rounded(p.r_xl)
                .bg(p.raised)
                .border_1()
                .border_color(p.accent)
                .flex()
                .flex_col()
                .gap(px(10.0))
                .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_mouse_down(gpui::MouseButton::Right, |_, _, cx| cx.stop_propagation())
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .px(p.sp(8.0))
                                .py(p.sp(4.0))
                                .rounded(p.r_md)
                                .bg(p.list)
                                .border_1()
                                .border_color(p.accent)
                                .child(Input::new(query_input).small().appearance(false).bordered(false)),
                        )
                        .child(
                            div()
                                .id("cmd-pal-close")
                                .px(px(8.0))
                                .py(px(5.0))
                                .rounded(p.r_md)
                                .bg(p.subtle_fill)
                                .text_size(px(11.5))
                                .text_color(p.text_secondary)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| cb_close(this, cx)))
                                .child("Esc"),
                        ),
                )
                .child(list),
        )
        .into_any_element()
}
