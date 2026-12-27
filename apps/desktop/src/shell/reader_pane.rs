use super::{
    FocusRegion, TmailShell, can_drop_messages_to_folder, extract_selected_text_boxes_text,
    load_attachment_metas,
};
use crate::gallery::{
    render_attachment_chip, render_link_hover_bubble, render_trust_strip_with_remote_node,
};
use crate::icons::{
    ICON_ARCHIVE, ICON_CHEVRON_DOWN, ICON_CHEVRON_UP, ICON_DOWNLOAD, ICON_FOLDER_INPUT,
    ICON_FORWARD, ICON_PAPERCLIP, ICON_REPLY, ICON_SEARCH, ICON_SHIELD_ALERT, ICON_STAR,
    ICON_TRASH_2, lucide_icon,
};
use crate::security_center::SecurityCenterTab;
use crate::shell::ActiveTab;
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, ClipboardItem, Context, Div, HighlightStyle, InteractiveElement, InteractiveText,
    IntoElement, MouseButton, ParentElement, StatefulInteractiveElement, Styled, StyledText,
    UnderlineStyle, div, img, prelude::FluentBuilder as _, px,
};
use gpui_component::Sizable as _;
use gpui_component::input::Input;
use gpui_component::menu::{ContextMenuExt as _, PopupMenuItem};
use gpui_component::tooltip::Tooltip;
use mail_core::domain::{PendingActionKind, SpamRuleKind};
use mail_core::presentation::{BadgeTone, scan_state_label, tr};
use mail_core::presentation::tokens::LAYOUT;
use mail_core::{EscapeHatchReason, RenderStage, ScanState};
use mail_protocol::dkim::DkimVerifyStatus;
use mail_protocol::privacy_proxy::{extract_origin, is_shared_cdn_host};
use mail_security::attachment_policy::OpenPolicyDecision;
use mail_security::openpgp::SignatureAuditStatus;
use mail_security::phishing::inspect_sender_headers;
use mail_security::spam_filter::SpamVerdict;

impl TmailShell {
    pub(crate) fn render_reader_pane(
        &self,
        p: &TmailPalette,
        show_back_button: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.settings.language;
        let Some(msg) = self.current_message() else {
            return div()
                .flex_1()
                .h_full()
                .bg(p.reader)
                .items_center()
                .justify_center()
                .flex()
                .p(p.sp(24.0))
                .child(
                    div()
                        .max_w(p.sp(420.0))
                        .p(p.sp(18.0))
                        .rounded(p.r_xl)
                        .bg(p.raised)
                        .border_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .flex_col()
                        .gap(p.sp(10.0))
                        .child(
                            div()
                                .text_size(p.sp(15.0))
                                .text_color(p.text_primary)
                                .child(tr(lang, "No message selected", "未选择邮件")),
                        )
                        .child(
                            div()
                                .text_size(p.sp(12.0))
                                .text_color(p.text_secondary)
                                .child(tr(
    lang,
    "Pick a thread from the list, press Ctrl+K for the Command Palette, or start a new encrypted email.",
    "从列表中选择一封邮件，按 Ctrl+K 打开命令面板，或开始撰写新的加密邮件。",
)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(p.sp(8.0))
                                .when(show_back_button, |d| {
                                    d.child(
                                        div()
                                            .id("btn-empty-back-list")
                                            .px(p.sp(10.0))
                                            .py(p.sp(5.0))
                                            .rounded(p.r_md)
                                            .bg(p.subtle_fill)
                                            .border_1()
                                            .border_color(p.border_subtle)
                                            .text_size(p.sp(12.0))
                                            .text_color(p.text_primary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.small_pane_mode =
                                                    super::SmallViewportMode::List;
                                                cx.notify();
                                            }))
                                            .child(tr(lang, "<- Back to List", "<- 返回列表")),
                                    )
                                })
                                .child(
                                    div()
                                        .id("btn-empty-compose")
                                        .px(p.sp(10.0))
                                        .py(p.sp(5.0))
                                        .rounded(p.r_md)
                                        .bg(p.accent)
                                        .text_size(p.sp(12.0))
                                        .text_color(p.text_on_accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_new_composer(window, cx);
                                        }))
                                        .child(tr(lang, "+ New Email", "+ 写新邮件")),
                                )
                                .child(
                                    div()
                                        .id("btn-empty-palette")
                                        .px(p.sp(10.0))
                                        .py(p.sp(5.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(p.sp(12.0))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_command_palette(window, cx);
                                        }))
                                        .child(tr(lang, "Command Palette (Ctrl+K)", "命令面板 (Ctrl+K)")),
                                ),
                        ),
                )
                .into_any_element();
        };

        let msg_id_for_retry = msg.id.clone();
        let active_render = self.latest_render.as_ref();
        let stage1 = active_render.map(|r| &r.stage1);
        let stage2 = active_render.map(|r| &r.stage2);
        let circuit_tripped = active_render.is_some_and(|r| r.circuit_tripped);

        let tool_btn_tip = |id: &'static str,
                            icon_path: Option<&'static str>,
                            label: String,
                            tip: &'static str,
                            active: bool| {
            let fg = if active { p.accent } else { p.text_primary };
            div()
                .id(id)
                .px(p.sp(8.0))
                .py(p.sp(4.0))
                .rounded(p.r_md)
                .bg(if active { p.selected } else { p.subtle_fill })
                .border_1()
                .border_color(if active { p.accent } else { p.border_subtle })
                .flex()
                .items_center()
                .gap(p.sp(4.0))
                .text_size(p.sp(11.5))
                .text_color(fg)
                .cursor_pointer()
                .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx))
                .when_some(icon_path, |d, path| {
                    d.child(lucide_icon(path, p.sp(13.0), fg))
                })
                .child(label)
        };
        let tool_btn_icon = |id: &'static str, icon_path: Option<&'static str>, label: String, active: bool| {
            let fg = if active { p.accent } else { p.text_primary };
            div()
                .id(id)
                .px(p.sp(8.0))
                .py(p.sp(4.0))
                .rounded(p.r_md)
                .bg(if active { p.selected } else { p.subtle_fill })
                .border_1()
                .border_color(if active { p.accent } else { p.border_subtle })
                .flex()
                .items_center()
                .gap(p.sp(4.0))
                .text_size(p.sp(11.5))
                .text_color(fg)
                .cursor_pointer()
                .when_some(icon_path, |d, path| {
                    d.child(lucide_icon(path, p.sp(13.0), fg))
                })
                .child(label)
        };
        let tool_btn = |id: &'static str, label: String, active: bool| {
            tool_btn_icon(id, None, label, active)
        };
        let sep_v = || div().w(px(1.0)).h(p.sp(18.0)).bg(p.border_subtle);

        let lang = self.settings.language;
        let remote_count = stage1.map(|s| s.remote_resource_count).unwrap_or(0);
        let reader_focused =
            self.keyboard_focus_visible && self.focus_region == FocusRegion::ReaderPane;
        let layer1_toolbar = div()
            .min_h(p.sp(f32::from(LAYOUT.toolbar_height)))
            .px(p.sp(14.0))
            .py(p.sp(6.0))
            .bg(p.chrome)
            .border_b_1()
            .when(reader_focused, |d| d.border_t_2().border_color(p.accent))
            .when(!reader_focused, |d| d.border_color(p.border_subtle))
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(p.sp(6.0))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(6.0))
                    .when(show_back_button, |d| {
                        d.child(
                            tool_btn(
                                "btn-small-back-list",
                                tr(lang, "<- Back", "<- 返回").to_owned(),
                                false,
                            )
                            .on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.small_pane_mode = super::SmallViewportMode::List;
                                    cx.notify();
                                }),
                            ),
                        )
                    })
                    .child(
                        tool_btn_tip(
                            "btn-prev-msg",
                            Some(ICON_CHEVRON_UP),
                            String::new(),
                            tr(lang, "Previous Message (Up / K)", "上一封邮件（Up / K）"),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.keyboard_focus_visible = false;
                            this.step_selection(-1, cx);
                        })),
                    )
                    .child(
                        tool_btn_tip(
                            "btn-next-msg",
                            Some(ICON_CHEVRON_DOWN),
                            String::new(),
                            tr(lang, "Next Message (Down / J)", "下一封邮件（Down / J）"),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.keyboard_focus_visible = false;
                            this.step_selection(1, cx);
                        })),
                    )
                    .child(sep_v())
                    .child(
                        tool_btn_tip(
                            "btn-plain-toggle",
                            None,
                            if self.prefer_plain_text {
                                tr(lang, "View: Plain Text", "视图：纯文本").to_owned()
                            } else {
                                tr(lang, "View: Auto (HTML/Safe)", "视图：自动（安全 HTML）").to_owned()
                            },
                            tr(
                                lang,
                                "Toggle Plain Text / HTML (Ctrl+Shift+T)",
                                "切换纯文本 / HTML 视图（Ctrl+Shift+T）",
                            ),
                            self.prefer_plain_text,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.prefer_plain_text = !this.prefer_plain_text;
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_btn(
                            "btn-dark-html-adapt",
                            if self.settings.dark_html_adapt {
                                tr(lang, "HTML: Dark", "HTML：暗色").to_owned()
                            } else {
                                tr(lang, "HTML: Paper", "HTML：纸白").to_owned()
                            },
                            self.settings.dark_html_adapt,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.dark_html_adapt = !this.settings.dark_html_adapt;
                            this.persist_settings();
                            this.dispatch_selected_render(cx);
                            cx.notify();
                        })),
                    )
                    .when(remote_count > 0, |d| {
                        let remote_locked = self.vault.enterprise_policy().lock_remote_content_blocked;
                        if remote_locked {
                            let (wbg, wfg, wbdr) = p.badge_colors(BadgeTone::Warning);
                            d.child(
                                div()
                                    .id("btn-remote-locked-policy")
                                    .px(p.sp(8.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_md)
                                    .bg(wbg)
                                    .border_1()
                                    .border_color(wbdr)
                                    .text_size(p.sp(11.0))
                                    .text_color(wfg)
                                    .child(if lang.is_zh() {
                                        format!("策略已锁定远图（已拦截 {remote_count} 张）")
                                    } else {
                                        format!(
                                            "Remote Locked by Policy ({remote_count} blocked)"
                                        )
                                    }),
                            )
                        } else {
                            let remote_urls = stage1
                                .map(|s| s.remote_image_urls.clone())
                                .unwrap_or_default();
                            d.child(
                                tool_btn(
                                    "btn-remote-once",
                                    if lang.is_zh() {
                                        format!("本次加载远图（{remote_count}）")
                                    } else {
                                        format!("Load Remote Once ({remote_count})")
                                    },
                                    self.allow_remote_for_current,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.load_remote_images_via_proxy(remote_urls.clone(), cx);
                                    cx.notify();
                                })),
                            )
                            .child(
                                tool_btn(
                                    "btn-remote-whitelist",
                                    tr(lang, "Always Allow...", "始终允许…").to_owned(),
                                    self.show_whitelist_popover,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_whitelist_popover = !this.show_whitelist_popover;
                                    cx.notify();
                                })),
                            )
                        }
                    })
                    .child(
                        tool_btn_tip(
                            "btn-find-in-page",
                            Some(ICON_SEARCH),
                            tr(lang, "Find (Ctrl+Shift+F)", "页内查找（Ctrl+Shift+F）").to_owned(),
                            tr(lang, "Find in Message (Ctrl+Shift+F)", "在邮件中查找（Ctrl+Shift+F）"),
                            self.find_in_page_open,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.toggle_find_in_page(window, cx);
                        })),
                    )
                    .child(sep_v())
                    .when(circuit_tripped, |d| {
                        let retry_id = msg_id_for_retry.clone();
                        d.child(
                            tool_btn(
                                "btn-retry-worker",
                                tr(lang, "Reset Circuit Breaker", "重置熔断器").to_owned(),
                                true,
                            )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Ok(mut sup) = this.supervisor.lock() {
                                        sup.reset_breaker(&retry_id);
                                    }
                                    this.dispatch_selected_render(cx);
                                    cx.notify();
                                })),
                        )
                    })
                    .child({
                        let mid = msg.id.clone();
                        let aid = msg.account_id.clone();
                        let next_kind = if msg.unread {
                            PendingActionKind::MarkRead
                        } else {
                            PendingActionKind::MarkUnread
                        };
                        tool_btn(
                            "btn-toggle-read",
                            if msg.unread {
                                tr(lang, "Mark Read", "标为已读").to_owned()
                            } else {
                                tr(lang, "Mark Unread", "标为未读").to_owned()
                            },
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let _ = this.vault.queue_local_flag_mutation(&aid, &mid, next_kind, false);
                            this.reload_messages_from_vault(cx);
                            cx.notify();
                        }))
                    })
                    .child({
                        let mid = msg.id.clone();
                        let aid = msg.account_id.clone();
                        let next_star = !msg.starred;
                        tool_btn_icon(
                            "btn-toggle-star",
                            Some(ICON_STAR),
                            if msg.starred {
                                tr(lang, "Unstar", "取消星标").to_owned()
                            } else {
                                tr(lang, "Star", "加星标").to_owned()
                            },
                            msg.starred,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let _ = this.vault.queue_local_flag_mutation(
                                &aid,
                                &mid,
                                PendingActionKind::SetStarred,
                                next_star,
                            );
                            this.reload_messages_from_vault(cx);
                            cx.notify();
                        }))
                    })
                    .child(
                        tool_btn_tip(
                            "btn-reply",
                            Some(ICON_REPLY),
                            tr(lang, "Reply", "回复").to_owned(),
                            tr(lang, "Reply (Ctrl+R)", "回复（Ctrl+R）"),
                            false,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_reply_composer(false, window, cx);
                        })),
                    )
                    .child(
                        tool_btn_tip(
                            "btn-reply-all",
                            Some(ICON_REPLY),
                            tr(lang, "Reply All", "全部回复").to_owned(),
                            tr(lang, "Reply All (Ctrl+Shift+R)", "全部回复（Ctrl+Shift+R）"),
                            false,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_reply_composer(true, window, cx);
                        })),
                    )
                    .child(
                        tool_btn_tip(
                            "btn-forward",
                            Some(ICON_FORWARD),
                            tr(lang, "Forward", "转发").to_owned(),
                            tr(lang, "Forward (Ctrl+L)", "转发（Ctrl+L）"),
                            false,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_forward_composer(window, cx);
                        })),
                    )
                    .child(sep_v())
                    .child(
                        tool_btn_tip(
                            "btn-archive",
                            Some(ICON_ARCHIVE),
                            tr(lang, "Archive", "归档").to_owned(),
                            tr(lang, "Archive (Ctrl+E)", "归档（Ctrl+E）"),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.trigger_move_with_undo("archive", "Archived", cx);
                        })),
                    )
                    .child(
                        tool_btn_tip(
                            "btn-move-to",
                            Some(ICON_FOLDER_INPUT),
                            tr(lang, "Move to…", "移动到…").to_owned(),
                            tr(
                                lang,
                                "Move message to folder (same account)",
                                "将邮件移动到同账户的其他文件夹",
                            ),
                            self.show_move_popover,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.show_move_popover = !this.show_move_popover;
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_btn_tip(
                            "btn-report-spam",
                            Some(ICON_SHIELD_ALERT),
                            tr(lang, "Spam", "垃圾").to_owned(),
                            "Train Bayesian spam filter & move to Spam",
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.report_selected_as_spam(cx);
                        })),
                    )
                    .child({
                        let in_purge = msg.folder_id.eq_ignore_ascii_case("trash")
                            || msg.folder_id.eq_ignore_ascii_case("spam");
                        let mid_purge = msg.id.clone();
                        tool_btn_tip(
                            "btn-delete",
                            Some(ICON_TRASH_2),
                            if in_purge {
                                tr(lang, "Delete Permanently", "永久删除").to_owned()
                            } else {
                                tr(lang, "Delete", "删除").to_owned()
                            },
                            if in_purge {
                                "Permanently purge message & encrypted blobs"
                            } else {
                                "Move to Trash (Delete)"
                            },
                            in_purge
                                && self
                                    .pending_perm_delete_ids
                                    .as_ref()
                                    .is_some_and(|v| v.contains(&mid_purge)),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if in_purge {
                                this.pending_perm_delete_ids = Some(vec![mid_purge.clone()]);
                                cx.notify();
                            } else {
                                this.trigger_move_with_undo("trash", "Deleted", cx);
                            }
                        }))
                    })
                    .child(sep_v())
                    .child({
                        let mid = msg.id.clone();
                        tool_btn(
                            "btn-toggle-tag",
                            tr(lang, "Tag: Important", "标签：重要").to_owned(),
                            false,
                        )
                        .on_click(
                            cx.listener(move |this, _, _, cx| {
                                if let Ok(tags) = this.vault.toggle_message_tag(&mid, "Important") {
                                    this.status_note = if this.settings.language.is_zh() {
                                        format!("已更新标签：{}", tags.join(", "))
                                    } else {
                                        format!("Updated tags: {}", tags.join(", "))
                                    };
                                    this.reload_messages_from_vault(cx);
                                }
                                cx.notify();
                            }),
                        )
                    })
                    .child(
                        tool_btn(
                            "btn-raw-source",
                            tr(lang, "Raw Source", "原始邮件").to_owned(),
                            self.raw_source_modal.is_some(),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_raw_source_modal(cx);
                        })),
                    )
                    .child(
                        tool_btn("btn-export-eml", tr(lang, "Save .eml…", "另存 .eml…").to_owned(), false)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.export_selected_eml_via_dialog(cx);
                            })),
                    )
                    .child({
                        let mid = msg.id.clone();
                        let aid = msg.account_id.clone();
                        let raw_uuid = msg.raw_blob_uuid.clone();
                        let already_dec = self
                            .decrypted_pgp_report
                            .as_ref()
                            .is_some_and(|(m, _)| m == &msg.id);
                        tool_btn(
                            "btn-decrypt-pgp",
                            tr(lang, "Decrypt / Verify", "解密 / 验签").to_owned(),
                            already_dec,
                        )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let is_smime = this
                                    .vault
                                    .load_raw_eml(&aid, raw_uuid.as_deref())
                                    .map(|b| {
                                        let s = String::from_utf8_lossy(&b);
                                        s.contains("application/pkcs7-mime")
                                            || s.contains("smime.p7m")
                                    })
                                    .unwrap_or(false);
                                let dec_res = if is_smime {
                                    this.vault.decrypt_and_verify_smime_message(
                                        &aid,
                                        &mid,
                                        raw_uuid.as_deref(),
                                    )
                                } else {
                                    this.vault.decrypt_and_rescan_message(
                                        &aid,
                                        &mid,
                                        raw_uuid.as_deref(),
                                    )
                                };
                                match dec_res {
                                    Ok(rep) => {
                                        let quarantined_cnt = rep
                                            .attachments
                                            .iter()
                                            .filter(|a| a.must_quarantine)
                                            .count();
                                        this.active_attachments =
                                            load_attachment_metas(&this.vault, &mid);
                                        this.quarantine_entries = this
                                            .vault
                                            .list_quarantined_attachments()
                                            .unwrap_or_default();
                                        this.status_note = if quarantined_cnt > 0 {
                                            if this.settings.language.is_zh() {
                                                format!(
                                                    "已解密；自动隔离 {quarantined_cnt} 个染毒附件！"
                                                )
                                            } else {
                                                format!(
                                                    "Decrypted message; {quarantined_cnt} Infected attachment(s) auto-quarantined!"
                                                )
                                            }
                                        } else if this.settings.language.is_zh() {
                                            format!(
                                                "已解密并验签（{} 个附件复扫未发现威胁）。",
                                                rep.attachments.len()
                                            )
                                        } else {
                                            format!(
                                                "Decrypted & verified ({} attachment(s) re-scanned clean).",
                                                rep.attachments.len()
                                            )
                                        };
                                        this.decrypted_pgp_report = Some((mid.clone(), rep));
                                    }
                                    Err(err) => {
                                        this.status_note = format!("Decrypt: {err}");
                                    }
                                }
                                cx.notify();
                            }))
                    })
                    .child({
                        let msg_clone = msg.clone();
                        let body_for_spam = stage1
                            .map(|s| s.plain_text.clone())
                            .unwrap_or_else(|| msg.preview.clone());
                        let in_spam = msg.folder_id.eq_ignore_ascii_case("spam")
                            || self
                                .folders
                                .iter()
                                .find(|f| f.id == msg.folder_id)
                                .is_some_and(|f| f.kind == mail_core::presentation::FolderKind::Spam);
                        let spam_badge = self
                            .active_spam_assessment
                            .as_ref()
                            .filter(|(mid, _)| mid == &msg.id)
                            .map(|(_, a)| match a.verdict {
                                SpamVerdict::Spam => {
                                    if lang.is_zh() {
                                        format!("垃圾 {:.0}%", a.score * 100.0)
                                    } else {
                                        format!("Spam {:.0}%", a.score * 100.0)
                                    }
                                }
                                SpamVerdict::Unsure => {
                                    if lang.is_zh() {
                                        format!("存疑 {:.0}%", a.score * 100.0)
                                    } else {
                                        format!("Unsure {:.0}%", a.score * 100.0)
                                    }
                                }
                                SpamVerdict::Ham => {
                                    if lang.is_zh() {
                                        format!("正常 {:.0}%", a.score * 100.0)
                                    } else {
                                        format!("Ham {:.0}%", a.score * 100.0)
                                    }
                                }
                            });
                        tool_btn(
                            "btn-mark-spam",
                            if in_spam {
                                tr(lang, "Not Spam", "非垃圾邮件").to_owned()
                            } else if let Some(b) = spam_badge {
                                if lang.is_zh() {
                                    format!("标记垃圾（{b}）")
                                } else {
                                    format!("Mark Spam ({b})")
                                }
                            } else {
                                tr(lang, "Mark Spam", "标记垃圾").to_owned()
                            },
                            in_spam,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let mark_as_spam = !msg_clone.folder_id.eq_ignore_ascii_case("spam");
                            if let Ok(stats) = this.vault.train_message_spam_feedback(
                                &msg_clone,
                                &body_for_spam,
                                mark_as_spam,
                            ) {
                                this.spam_stats = stats;
                                this.reload_messages_from_vault(cx);
                                this.status_note = if mark_as_spam {
                                    format!(
                                        "Trained local Bayesian model as SPAM ({} spam / {} ham) & moved to Spam.",
                                        stats.total_spam_docs, stats.total_ham_docs
                                    )
                                } else {
                                    format!(
                                        "Trained local Bayesian model as HAM ({} spam / {} ham) & moved to Inbox.",
                                        stats.total_spam_docs, stats.total_ham_docs
                                    )
                                };
                            }
                            cx.notify();
                        }))
                    })
                    .child({
                        let sender_addr = msg.sender_address.clone();
                        tool_btn("btn-block-sender", tr(lang, "Block Sender", "屏蔽发件人").to_owned(), false).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.add_deterministic_spam_rule(
                                    SpamRuleKind::BlockSender,
                                    &sender_addr,
                                    cx,
                                );
                            }),
                        )
                    })
                    .child({
                        let sender_addr = msg.sender_address.clone();
                        tool_btn("btn-trust-sender", tr(lang, "Trust Sender", "信任发件人").to_owned(), false).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.add_deterministic_spam_rule(
                                    SpamRuleKind::AllowSender,
                                    &sender_addr,
                                    cx,
                                );
                            }),
                        )
                    })
                    .child(sep_v())
                    .child(
                        tool_btn("btn-msg-to-task", tr(lang, "To Task", "转为待办").to_owned(), false)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.create_task_from_current_message(cx);
                            })),
                    )
                    .child(
                        tool_btn("btn-msg-to-event", tr(lang, "To Event", "转为日程").to_owned(), false)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.create_event_from_current_message(cx);
                            })),
                    )
                    .child({
                        let sender_norm = msg.sender_address.trim().to_ascii_lowercase();
                        let already_saved = !sender_norm.is_empty()
                            && self.pim.known_contact_emails.contains(&sender_norm);
                        tool_btn(
                            "btn-msg-save-sender",
                            if already_saved {
                                tr(lang, "In Contacts", "已添加联系人").to_owned()
                            } else {
                                tr(lang, "Add to Contacts", "添加为联系人").to_owned()
                            },
                            already_saved,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.save_sender_from_current_message(cx);
                        }))
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        tool_btn(
                            "btn-reader-layout",
                            if lang.is_zh() {
                                format!(
                                    "停靠：{}",
                                    mail_core::presentation::reading_pane_layout_label(
                                        lang,
                                        self.settings.reading_pane_layout
                                    )
                                )
                            } else {
                                format!(
                                    "Dock: {}",
                                    mail_core::presentation::reading_pane_layout_label(
                                        lang,
                                        self.settings.reading_pane_layout
                                    )
                                )
                            },
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cycle_reading_pane_layout(cx);
                        })),
                    )
                    .child(
                        tool_btn("btn-zoom-out", "-".to_owned(), false).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.zoom_milli = this.zoom_milli.saturating_sub(100).max(700);
                                this.schedule_debounced_render(cx);
                                cx.notify();
                            },
                        )),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.5))
                            .text_color(p.text_secondary)
                            .child(format!("{}%", self.zoom_milli / 10)),
                    )
                    .child(
                        tool_btn("btn-zoom-in", "+".to_owned(), false).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.zoom_milli = (this.zoom_milli + 100).min(1500);
                                this.schedule_debounced_render(cx);
                                cx.notify();
                            },
                        )),
                    ),
            );

        let tags: Vec<String> = serde_json::from_str(&msg.tags_json).unwrap_or_default();
        let mut tags_row = div().flex().flex_wrap().items_center().gap(p.sp(6.0));
        for (tidx, tag) in tags.into_iter().enumerate() {
            let tag_remove = tag.clone();
            tags_row = tags_row.child(
                div()
                    .px(p.sp(7.0))
                    .py(p.sp(2.0))
                    .rounded(p.r_sm)
                    .bg(p.accent_subtle)
                    .flex()
                    .items_center()
                    .gap(p.sp(4.0))
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.accent)
                            .child(tag),
                    )
                    .child(
                        div()
                            .id(("btn-remove-tag", tidx))
                            .px(p.sp(2.0))
                            .rounded(p.r_sm)
                            .text_size(p.sp(10.5))
                            .text_color(p.text_secondary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.remove_tag_from_current_message(&tag_remove, cx);
                            }))
                            .child("×"),
                    ),
            );
        }
        tags_row = tags_row.child(
            div()
                .id("btn-open-tag-editor")
                .px(p.sp(7.0))
                .py(p.sp(2.0))
                .rounded(p.r_sm)
                .bg(if self.tag_editor_open {
                    p.selected
                } else {
                    p.subtle_fill
                })
                .border_1()
                .border_color(if self.tag_editor_open {
                    p.accent
                } else {
                    p.border_subtle
                })
                .text_size(p.sp(10.5))
                .text_color(if self.tag_editor_open {
                    p.accent
                } else {
                    p.text_secondary
                })
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.tag_editor_open = !this.tag_editor_open;
                    cx.notify();
                }))
                .child(if self.tag_editor_open {
                    tr(lang, "Close Tag", "收起标签")
                } else {
                    tr(lang, "+ Tag", "+ 标签")
                }),
        );
        if self.tag_editor_open {
            tags_row = tags_row
                .child(
                    div()
                        .id("reader-tag-input-box")
                        .w(p.sp(170.0))
                        .px(p.sp(6.0))
                        .py(p.sp(1.0))
                        .rounded(p.r_sm)
                        .bg(p.list)
                        .border_1()
                        .border_color(p.border_subtle)
                        .child(
                            Input::new(&self.tag_input)
                                .small()
                                .appearance(false)
                                .bordered(false),
                        ),
                )
                .child(
                    div()
                        .id("btn-add-custom-tag")
                        .px(p.sp(8.0))
                        .py(p.sp(2.0))
                        .rounded(p.r_sm)
                        .bg(p.accent)
                        .text_size(p.sp(10.5))
                        .text_color(p.text_on_accent)
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.add_custom_tag_to_current_message(Some(win), cx);
                        }))
                        .child(tr(lang, "Add", "添加")),
                );
        }

        let layer2_subject = div()
            .flex()
            .flex_col()
            .gap(p.sp(6.0))
            .child(
                div()
                    .text_size(p.sp(18.0))
                    .text_color(p.text_primary)
                    .child(msg.subject.clone()),
            )
            .child(tags_row);

        let sender_risk = inspect_sender_headers(&msg.sender_name, &msg.sender_address, None);
        let acct_id_dkim = msg.account_id.clone();
        let raw_uuid_dkim = msg.raw_blob_uuid.clone();
        let unverified_auth = !(msg.spf_pass && msg.dkim_pass && msg.dmarc_pass);

        let expanded_headers_text = if self.show_full_headers {
            self.vault
                .load_raw_eml(&msg.account_id, msg.raw_blob_uuid.as_deref())
                .map(|raw| super::extract_rfc5322_header_block(&raw, super::MAX_RAW_HEADER_CHARS))
                .ok()
        } else {
            None
        };

        let layer3_sender = div()
            .p(p.sp(12.0))
            .rounded(p.r_md)
            .bg(p.raised)
            .border_1()
            .border_color(if sender_risk.has_warning {
                p.status_warning
            } else {
                p.border_subtle
            })
            .flex()
            .flex_col()
            .gap(p.sp(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(10.0))
                            .child(
                                div()
                                    .size(p.sp(32.0))
                                    .rounded(p.r_pill)
                                    .bg(p.accent_subtle)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(p.sp(13.0))
                                    .text_color(p.accent)
                                    .child(
                                        msg.sender_name
                                            .chars()
                                            .next()
                                            .unwrap_or('?')
                                            .to_string(),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_size(p.sp(13.0))
                                            .text_color(p.text_primary)
                                            .child(msg.sender_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(p.sp(11.5))
                                            .text_color(if sender_risk.has_warning {
                                                p.status_warning
                                            } else {
                                                p.text_secondary
                                            })
                                            .child(format!("<{}>", msg.sender_address)),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .id("btn-toggle-full-headers")
                                    .px(p.sp(7.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_sm)
                                    .bg(if self.show_full_headers {
                                        p.selected
                                    } else {
                                        p.subtle_fill
                                    })
                                    .border_1()
                                    .border_color(if self.show_full_headers {
                                        p.accent
                                    } else {
                                        p.border_subtle
                                    })
                                    .text_size(p.sp(10.5))
                                    .text_color(if self.show_full_headers {
                                        p.accent
                                    } else {
                                        p.text_secondary
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_full_headers = !this.show_full_headers;
                                        cx.notify();
                                    }))
                                    .child(if self.show_full_headers {
                                        tr(lang, "Headers ^", "信头 ^")
                                    } else {
                                        tr(lang, "Headers v", "信头 v")
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_tertiary)
                                    .child(mail_core::presentation::localized_time_label(
                                        lang,
                                        &msg.time_label,
                                    )),
                            ),
                    ),
            )
            .when_some(expanded_headers_text, |d, hdr_txt| {
                d.child(
                    div()
                        .p(p.sp(8.0))
                        .rounded(p.r_sm)
                        .bg(p.list)
                        .border_1()
                        .border_color(p.border_subtle)
                        .text_size(p.sp(11.0))
                        .text_color(p.text_secondary)
                        .child(hdr_txt),
                )
            })
            .when(sender_risk.has_warning, |d| {
                let (wbg, wfg, wbdr) = p.badge_colors(BadgeTone::Warning);
                d.child(
                    div()
                        .px(p.sp(8.0))
                        .py(p.sp(4.0))
                        .rounded(p.r_sm)
                        .bg(wbg)
                        .border_1()
                        .border_color(wbdr)
                        .text_size(p.sp(11.0))
                        .text_color(wfg)
                        .child(sender_risk.reasons.join("; ")),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child({
                        let remote_node = (remote_count > 0).then(|| {
                            let loaded_n = self.resolved_remote_images.len();
                            let failed_n = self.remote_failed_reasons.len();
                            let attempted = loaded_n > 0 || failed_n > 0;
                            let tone = if attempted && failed_n == 0 {
                                BadgeTone::Neutral
                            } else if failed_n > 0 {
                                BadgeTone::Warning
                            } else {
                                BadgeTone::Privacy
                            };
                            let (rbg, rfg, rbdr) = p.badge_colors(tone);
                            let arrow = if self.show_remote_urls_popover { "▴" } else { "▾" };
                            let label = if attempted {
                                if failed_n > 0 {
                                    if lang.is_zh() {
                                        format!("已加载 {loaded_n}/{remote_count} 张远图（{failed_n} 张失败） {arrow}")
                                    } else {
                                        format!("Loaded {loaded_n}/{remote_count} Remote ({failed_n} Failed) {arrow}")
                                    }
                                } else if lang.is_zh() {
                                    format!("已通过隐私代理加载 {loaded_n} 张远程图片 {arrow}")
                                } else {
                                    format!("Loaded {loaded_n} Remote Image(s) via Proxy {arrow}")
                                }
                            } else if lang.is_zh() {
                                format!("已拦截 {remote_count} 张远程图片 {arrow}")
                            } else {
                                format!("Blocked {remote_count} Remote Image(s) {arrow}")
                            };
                            div()
                                .id("btn-toggle-remote-urls-popover")
                                .px(p.sp(7.0))
                                .py(p.sp(2.0))
                                .rounded(p.r_sm)
                                .bg(rbg)
                                .border_1()
                                .border_color(if self.show_remote_urls_popover {
                                    p.accent
                                } else {
                                    rbdr
                                })
                                .text_size(p.sp(11.0))
                                .text_color(rfg)
                                .cursor_pointer()
                                .hover(|s| s.border_color(p.accent))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_remote_urls_popover = !this.show_remote_urls_popover;
                                    cx.notify();
                                }))
                                .child(label)
                                .into_any_element()
                        });
                        render_trust_strip_with_remote_node(
                            p,
                            lang,
                            msg.spf_pass,
                            msg.dkim_pass,
                            msg.dmarc_pass,
                            msg.phishing_warning || sender_risk.has_warning,
                            remote_count,
                            self.allow_remote_for_current,
                            self.prefer_plain_text,
                            msg.scan_state,
                            remote_node,
                        )
                    })
                    .when_some(
                        self.settings
                            .extract_verification_codes
                            .then(|| {
                                let body_src = stage1
                                    .map(|s| s.plain_text.as_str())
                                    .unwrap_or(&msg.preview);
                                let otp_key = (msg.id.clone(), body_src.len(), stage1.is_some());
                                if let Some((ref k, ref cached)) = *self.cached_otp.borrow() {
                                    if k == &otp_key {
                                        return cached.clone();
                                    }
                                }
                                let computed =
                                    mail_core::presentation::extract_verification_code(body_src)
                                        .or_else(|| {
                                            mail_core::presentation::extract_verification_code(
                                                &msg.subject,
                                            )
                                        });
                                *self.cached_otp.borrow_mut() = Some((otp_key, computed.clone()));
                                computed
                            })
                            .flatten(),
                        |d, otp_code| {
                            let (otp_bg, otp_fg, otp_bdr) = p.badge_colors(BadgeTone::Info);
                            let otp_copy = otp_code.clone();
                            d.child(
                                div()
                                    .id("btn-copy-otp")
                                    .px(p.sp(8.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_pill)
                                    .bg(otp_bg)
                                    .border_1()
                                    .border_color(otp_bdr)
                                    .text_size(p.sp(11.0))
                                    .text_color(otp_fg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            otp_copy.clone(),
                                        ));
                                        this.status_note = if this.settings.language.is_zh() {
                                            format!("已复制验证码 `{otp_copy}` 到剪贴板。")
                                        } else {
                                            format!(
                                                "Copied verification code `{otp_copy}` to clipboard."
                                            )
                                        };
                                        cx.notify();
                                    }))
                                    .child(if lang.is_zh() {
                                        format!("验证码：{otp_code} · 点击复制")
                                    } else {
                                        format!("OTP: {otp_code} · Copy")
                                    }),
                            )
                        },
                    )
                    .when(unverified_auth, |d| {
                        d.child(
                            div()
                                .id("btn-manual-dkim-verify")
                                .px(p.sp(8.0))
                                .py(p.sp(2.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .border_1()
                                .border_color(p.border_subtle)
                                .text_size(p.sp(11.0))
                                .text_color(p.text_primary)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    match this.vault.verify_dkim_manually(&acct_id_dkim, raw_uuid_dkim.as_deref()) {
                                        Ok(rep) => {
                                            let tone = match rep.status {
                                                DkimVerifyStatus::Pass => BadgeTone::Success,
                                                DkimVerifyStatus::FailBodyHashMismatch
                                                | DkimVerifyStatus::FailSignature => {
                                                    BadgeTone::Danger
                                                }
                                                DkimVerifyStatus::DnsKeyMissing
                                                | DkimVerifyStatus::DnsNetworkError
                                                | DkimVerifyStatus::UnsupportedOrMalformed => {
                                                    BadgeTone::Warning
                                                }
                                            };
                                            this.manual_dkim_note =
                                                Some((tone, format!("Manual DKIM: {}", rep.detail)));
                                            this.ledger_entries = this
                                                .vault
                                                .recent_ledger_entries(40)
                                                .unwrap_or_default();
                                            this.status_note = rep.detail;
                                        }
                                        Err(e) => {
                                            this.manual_dkim_note = Some((
                                                BadgeTone::Warning,
                                                format!("Manual DKIM check error: {e}"),
                                            ));
                                        }
                                    }
                                    cx.notify();
                                }))
                                .child(tr(lang, "Verify DKIM (Manual DNS)", "验证 DKIM（手动 DNS）")),
                        )
                    }),
            )
            .when_some(self.manual_dkim_note.as_ref(), |d, (tone, note)| {
                let (bg, fg, bdr) = p.badge_colors(*tone);
                d.child(
                    div()
                        .px(p.sp(8.0))
                        .py(p.sp(4.0))
                        .rounded(p.r_sm)
                        .bg(bg)
                        .border_1()
                        .border_color(bdr)
                        .text_size(p.sp(11.0))
                        .text_color(fg)
                        .child(note.clone()),
                )
            });

        let remote_urls_popover: Option<Div> = if self.show_remote_urls_popover && remote_count > 0 {
            let urls = stage1
                .map(|s| s.remote_image_urls.clone())
                .unwrap_or_default();
            let urls_for_all = urls.clone();
            let urls_for_load = urls.clone();
            let (badge_bg, badge_fg, badge_bdr) = p.badge_colors(if self.allow_remote_for_current {
                BadgeTone::Neutral
            } else {
                BadgeTone::Privacy
            });
            let mut list_col = div()
                .id("remote-urls-popover-scroll")
                .overflow_y_scroll()
                .max_h(p.sp(200.0))
                .flex()
                .flex_col()
                .gap(p.sp(6.0));
            if urls.is_empty() {
                list_col = list_col.child(
                    div()
                        .text_size(p.sp(11.0))
                        .text_color(p.text_secondary)
                        .child(tr(
                            lang,
                            "Remote image count detected, waiting for parsed URL details.",
                            "已检测到远程图片引用，等待解析链接明细。",
                        )),
                );
            } else {
                for (idx, u) in urls.iter().enumerate() {
                    let host_label = extract_origin(u)
                        .ok()
                        .and_then(|o| o.split("://").nth(1).map(str::to_owned))
                        .unwrap_or_else(|| "unknown-host".to_owned());
                    let u_copy = u.clone();
                    let u_display = u.clone();
                    let is_loaded = self.resolved_remote_images.contains_key(u);
                    let fail_reason = self.remote_failed_reasons.get(u).cloned();
                    let (ok_bg, ok_fg, ok_bdr) = p.badge_colors(BadgeTone::Success);
                    let (err_bg, err_fg, err_bdr) = p.badge_colors(BadgeTone::Warning);
                    list_col = list_col.child(
                        div()
                            .p(p.sp(6.0))
                            .rounded(p.r_sm)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_tertiary)
                                    .child(format!("{}.", idx + 1)),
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
                                            .flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(p.sp(6.0))
                                            .child(
                                                div()
                                                    .px(p.sp(5.0))
                                                    .py(p.sp(1.0))
                                                    .rounded(p.r_sm)
                                                    .bg(badge_bg)
                                                    .border_1()
                                                    .border_color(badge_bdr)
                                                    .text_size(p.sp(10.0))
                                                    .text_color(badge_fg)
                                                    .child(host_label),
                                            )
                                            .when(is_loaded, |d| {
                                                d.child(
                                                    div()
                                                        .px(p.sp(5.0))
                                                        .py(p.sp(1.0))
                                                        .rounded(p.r_sm)
                                                        .bg(ok_bg)
                                                        .border_1()
                                                        .border_color(ok_bdr)
                                                        .text_size(p.sp(10.0))
                                                        .text_color(ok_fg)
                                                        .child(tr(lang, "Loaded", "已加载")),
                                                )
                                            })
                                            .when(fail_reason.is_some(), |d| {
                                                d.child(
                                                    div()
                                                        .px(p.sp(5.0))
                                                        .py(p.sp(1.0))
                                                        .rounded(p.r_sm)
                                                        .bg(err_bg)
                                                        .border_1()
                                                        .border_color(err_bdr)
                                                        .text_size(p.sp(10.0))
                                                        .text_color(err_fg)
                                                        .child(tr(lang, "Failed", "失败")),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .min_w_0()
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_secondary)
                                            .overflow_hidden()
                                            .child(u_display),
                                    )
                                    .when_some(fail_reason, |d, reason| {
                                        d.child(
                                            div()
                                                .w_full()
                                                .min_w_0()
                                                .text_size(p.sp(10.5))
                                                .text_color(err_fg)
                                                .child(reason),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id(("btn-copy-remote-url", idx))
                                    .flex_shrink_0()
                                    .px(p.sp(6.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(p.border_subtle)
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            u_copy.clone(),
                                        ));
                                        this.status_note = if this.settings.language.is_zh() {
                                            "已复制远程图片链接。".to_owned()
                                        } else {
                                            "Copied remote image URL.".to_owned()
                                        };
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Copy", "复制")),
                            ),
                    );
                }
            }

            Some(
                div()
                    .p(p.sp(10.0))
                    .rounded(p.r_md)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .text_size(p.sp(12.0))
                                    .text_color(p.text_primary)
                                    .child(if self.allow_remote_for_current {
                                        if lang.is_zh() {
                                            format!("已加载的远程图片链接（{}）", urls.len())
                                        } else {
                                            format!("Loaded Remote Image URLs ({})", urls.len())
                                        }
                                    } else if lang.is_zh() {
                                        format!("已拦截的远程图片链接（{}）", urls.len())
                                    } else {
                                        format!("Blocked Remote Image URLs ({})", urls.len())
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(p.sp(6.0))
                                    .when(!urls.is_empty(), |d| {
                                        d.child(
                                            div()
                                                .id("btn-copy-all-remote-urls")
                                                .px(p.sp(8.0))
                                                .py(p.sp(3.0))
                                                .rounded(p.r_sm)
                                                .bg(p.subtle_fill)
                                                .border_1()
                                                .border_color(p.border_subtle)
                                                .text_size(p.sp(11.0))
                                                .text_color(p.text_primary)
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(
                                                            urls_for_all.join("\n"),
                                                        ),
                                                    );
                                                    this.status_note =
                                                        if this.settings.language.is_zh() {
                                                            format!(
                                                                "已复制 {} 条远程图片链接。",
                                                                urls_for_all.len()
                                                            )
                                                        } else {
                                                            format!(
                                                                "Copied {} remote image URL(s).",
                                                                urls_for_all.len()
                                                            )
                                                        };
                                                    cx.notify();
                                                }))
                                                .child(tr(lang, "Copy All", "复制全部")),
                                        )
                                    })
                                    .when(
                                        (!self.allow_remote_for_current
                                            || !self.remote_failed_reasons.is_empty())
                                            && !urls.is_empty(),
                                        |d| {
                                        d.child(
                                            div()
                                                .id("btn-remote-popover-load-once")
                                                .px(p.sp(8.0))
                                                .py(p.sp(3.0))
                                                .rounded(p.r_sm)
                                                .bg(p.accent)
                                                .text_size(p.sp(11.0))
                                                .text_color(p.text_on_accent)
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.load_remote_images_via_proxy(
                                                        urls_for_load.clone(),
                                                        cx,
                                                    );
                                                    cx.notify();
                                                }))
                                                .child(if !self.remote_failed_reasons.is_empty() {
                                                    tr(lang, "Retry", "重试")
                                                } else {
                                                    tr(lang, "Load Once", "本次加载")
                                                }),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id("btn-remote-popover-allow")
                                            .px(p.sp(8.0))
                                            .py(p.sp(3.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .border_1()
                                            .border_color(p.border_subtle)
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_primary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.show_remote_urls_popover = false;
                                                this.show_whitelist_popover = true;
                                                cx.notify();
                                            }))
                                            .child(tr(lang, "Always Allow...", "始终允许...")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-remote-popover-close")
                                            .px(p.sp(7.0))
                                            .py(p.sp(3.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.show_remote_urls_popover = false;
                                                cx.notify();
                                            }))
                                            .child(tr(lang, "Close", "关闭")),
                                    ),
                            ),
                    )
                    .child(list_col),
            )
        } else {
            None
        };

        let whitelist_popover: Option<Div> = if self.show_whitelist_popover && remote_count > 0 {
            let urls = stage1
                .map(|s| s.remote_image_urls.clone())
                .unwrap_or_default();
            let first_origin = urls
                .first()
                .and_then(|u| extract_origin(u).ok())
                .unwrap_or_else(|| "https://unknown.invalid".to_owned());
            let host = first_origin
                .split("://")
                .nth(1)
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("");
            let shared_cdn = is_shared_cdn_host(host);
            let sender_key = msg.sender_address.clone();
            let origin_save = first_origin.clone();
            let (warn_bg, warn_fg, warn_border) = p.badge_colors(BadgeTone::Warning);
            Some(
                div()
                    .p(p.sp(10.0))
                    .rounded(p.r_md)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .text_color(p.text_primary)
                            .child(format!(
                                "Composite Whitelist Rule: ({}) + ({})",
                                msg.sender_address, first_origin
                            )),
                    )
                    .when(shared_cdn, |d| {
                        d.child(
                            div()
                                .px(p.sp(8.0))
                                .py(p.sp(4.0))
                                .rounded(p.r_sm)
                                .bg(warn_bg)
                                .border_1()
                                .border_color(warn_border)
                                .text_size(p.sp(11.0))
                                .text_color(warn_fg)
                                .child(tr(
    lang,
    "Shared CDN detected: rule strictly scoped to this sender only; bare origin global allow is blocked.",
    "检测到共享 CDN：规则严格仅绑定此发件人，禁止对裸域名全局放行。",
)),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .gap(p.sp(6.0))
                            .child(
                                div()
                                    .id("btn-confirm-composite-wl")
                                    .px(p.sp(8.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_md)
                                    .bg(p.accent)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if this
                                            .vault
                                            .add_composite_remote_whitelist(
                                                &sender_key,
                                                &origin_save,
                                            )
                                            .is_ok()
                                        {
                                            this.whitelist_rules = this
                                                .vault
                                                .list_remote_whitelist()
                                                .unwrap_or_default();
                                            this.show_whitelist_popover = false;
                                            this.load_remote_images_via_proxy(urls.clone(), cx);
                                        }
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Save Composite Rule & Load", "保存复合规则并加载")),
                            )
                            .child(
                                div()
                                    .id("btn-cancel-composite-wl")
                                    .px(p.sp(8.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_whitelist_popover = false;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Cancel", "取消")),
                            ),
                    ),
            )
        } else {
            None
        };

        let attachments = if !self.active_attachments.is_empty() {
            self.active_attachments.as_slice()
        } else {
            stage1.map(|s| s.attachments.as_slice()).unwrap_or(&[])
        };
        let layer4_attachments = if attachments.is_empty() {
            None
        } else {
            let msg_id_for_att = msg.id.clone();
            let mut tray = div().flex().flex_wrap().gap(p.sp(8.0));
            for (idx, att) in attachments.iter().enumerate() {
                let att_id = format!("{msg_id_for_att}-{}", att.part_id);
                let att_id_scan = att_id.clone();
                let att_id_open = att_id.clone();
                let msg_id_save = msg_id_for_att.clone();
                let part_id_save = att.part_id.clone();
                let is_infected = att.scan_state == ScanState::Infected;
                let att_scan_state = att.scan_state;
                let action_btn = if is_infected {
                    div()
                        .id(("att-sec-center", idx))
                        .px(p.sp(7.0))
                        .py(p.sp(3.0))
                        .rounded(p.r_sm)
                        .bg(p.subtle_fill)
                        .text_size(p.sp(11.0))
                        .text_color(p.status_danger)
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.quarantine_entries = this
                                .vault
                                .list_quarantined_attachments()
                                .unwrap_or_default();
                            this.security_center.active_tab = SecurityCenterTab::Quarantine;
                            this.active_tab = ActiveTab::SecurityCenter;
                            cx.notify();
                        }))
                        .child(tr(lang, "Security Center", "安全中心"))
                } else {
                    div()
                        .id(("att-policy-check", idx))
                        .px(p.sp(7.0))
                        .py(p.sp(3.0))
                        .rounded(p.r_sm)
                        .bg(p.subtle_fill)
                        .text_size(p.sp(11.0))
                        .text_color(p.text_primary)
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let cur_lang = this.settings.language;
                            match this.vault.evaluate_attachment_open(&att_id_open) {
                                Ok(OpenPolicyDecision::BlockedInfected { reason })
                                | Ok(OpenPolicyDecision::SanitizedWorkerOrTextOnly { reason })
                                | Ok(OpenPolicyDecision::SaveOnlyWithConfirmation { reason }) => {
                                    this.status_note = if cur_lang.is_zh() {
                                        format!("打开校验拦截：{reason}")
                                    } else {
                                        reason
                                    };
                                }
                                Ok(OpenPolicyDecision::Allowed { caution }) => {
                                    this.status_note = match caution {
                                        Some(msg) if att_scan_state != ScanState::EngineVerifiedNoDetection => {
                                            if cur_lang.is_zh() {
                                                format!(
                                                    "打开校验提醒：附件当前状态为「{}」（未经杀毒引擎验证），请先点击「扫描」后再打开或导出。",
                                                    scan_state_label(cur_lang, att_scan_state)
                                                )
                                            } else {
                                                format!(
                                                    "Open check caution: {msg}. Click Scan first before opening or exporting."
                                                )
                                            }
                                        }
                                        Some(msg) => msg,
                                        None => tr(
                                            cur_lang,
                                            "Attachment passed open policy check (sandboxed export ready).",
                                            "打开校验通过（已通过引擎验证，可安全另存导出）。",
                                        )
                                        .to_owned(),
                                    };
                                }
                                Err(e) => {
                                    this.status_note = if cur_lang.is_zh() {
                                        format!("打开校验失败：{e}")
                                    } else {
                                        format!("Policy check note: {e}")
                                    };
                                }
                            }
                            cx.notify();
                        }))
                        .child(tr(lang, "Open Check", "打开校验"))
                };

                let scan_btn = div()
                    .id(("att-scan-now", idx))
                    .px(p.sp(7.0))
                    .py(p.sp(3.0))
                    .rounded(p.r_sm)
                    .bg(p.subtle_fill)
                    .text_size(p.sp(11.0))
                    .text_color(p.text_secondary)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        match this.vault.scan_attachment_now(&att_id_scan) {
                            Ok(rep) => {
                                this.active_attachments =
                                    load_attachment_metas(&this.vault, &this.selected_msg_id);
                                this.quarantine_entries = this
                                    .vault
                                    .list_quarantined_attachments()
                                    .unwrap_or_default();
                                this.reload_messages_from_vault(cx);
                                this.status_note = if this.settings.language.is_zh() {
                                    format!(
                                        "附件扫描完成（{}）：{}",
                                        scan_state_label(this.settings.language, rep.state),
                                        rep.detail
                                    )
                                } else {
                                    format!("Scan {:?}: {}", rep.state, rep.detail)
                                };
                            }
                            Err(e) => {
                                this.status_note = if this.settings.language.is_zh() {
                                    format!("附件扫描失败：{e}")
                                } else {
                                    format!("Attachment scan error: {e}")
                                };
                            }
                        }
                        cx.notify();
                    }))
                    .child(tr(lang, "Scan", "扫描"));

                let is_pdf = att.filename.to_ascii_lowercase().ends_with(".pdf")
                    || att.mime_type.eq_ignore_ascii_case("application/pdf");
                let is_ics = att.filename.to_ascii_lowercase().ends_with(".ics")
                    || att.mime_type.eq_ignore_ascii_case("text/calendar");
                let is_vcf = att.filename.to_ascii_lowercase().ends_with(".vcf")
                    || att.mime_type.eq_ignore_ascii_case("text/vcard")
                    || att.mime_type.eq_ignore_ascii_case("text/x-vcard");
                let msg_id_pim = msg_id_for_att.clone();
                let part_id_pim = att.part_id.clone();
                let msg_id_pdf = msg_id_for_att.clone();
                let acct_id_pdf = msg.account_id.clone();
                let part_id_pdf = att.part_id.clone();
                let att_id_pdf = att_id.clone();

                let msg_id_ctx = msg_id_for_att.clone();
                let part_id_ctx = att.part_id.clone();
                let att_id_ctx = att_id.clone();
                let acct_id_ctx = msg.account_id.clone();
                let shell_weak_att = cx.entity().downgrade();

                tray = tray.child(
                    div()
                        .id(("att-ctx", idx))
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(p.sp(6.0))
                        .context_menu(move |menu, _window, _cx| {
                            let mut m = menu;
                            if !is_infected {
                                let sw = shell_weak_att.clone();
                                let mid = msg_id_ctx.clone();
                                let pid = part_id_ctx.clone();
                                m = m.item(
                                    PopupMenuItem::new(tr(
                                        lang,
                                        "Save Attachment As…",
                                        "附件另存为…",
                                    ))
                                    .on_click(
                                    move |_, _, cx| {
                                        let _ = sw.update(cx, |this, cx| {
                                            this.save_attachment_via_dialog(&mid, &pid, cx);
                                        });
                                    },
                                ));
                            }
                            let sw_scan = shell_weak_att.clone();
                            let aid_scan = att_id_ctx.clone();
                            m = m.item(
                                PopupMenuItem::new(tr(
                                    lang,
                                    "Re-Scan with AV Engine",
                                    "使用杀毒引擎重新扫描",
                                ))
                                .on_click(
                                move |_, _, cx| {
                                    let _ = sw_scan.update(cx, |this, cx| {
                                        match this.vault.scan_attachment_now(&aid_scan) {
                                            Ok(rep) => {
                                                this.active_attachments = load_attachment_metas(
                                                    &this.vault,
                                                    &this.selected_msg_id,
                                                );
                                                this.quarantine_entries = this
                                                    .vault
                                                    .list_quarantined_attachments()
                                                    .unwrap_or_default();
                                                this.reload_messages_from_vault(cx);
                                                this.status_note = if this.settings.language.is_zh() {
                                                    format!(
                                                        "附件扫描完成（{}）：{}",
                                                        scan_state_label(this.settings.language, rep.state),
                                                        rep.detail
                                                    )
                                                } else {
                                                    format!("Scan {:?}: {}", rep.state, rep.detail)
                                                };
                                            }
                                            Err(e) => {
                                                this.status_note = if this.settings.language.is_zh() {
                                                    format!("附件扫描失败：{e}")
                                                } else {
                                                    format!("Attachment scan error: {e}")
                                                };
                                            }
                                        }
                                        cx.notify();
                                    });
                                },
                            ));
                            if is_pdf && !is_infected {
                                let sw_pdf = shell_weak_att.clone();
                                let mid_p = msg_id_ctx.clone();
                                let pid_p = part_id_ctx.clone();
                                let aid_p = acct_id_ctx.clone();
                                let attid_p = att_id_ctx.clone();
                                m = m.separator().item(
                                    PopupMenuItem::new(tr(
                                        lang,
                                        "Sandboxed PDF Preview",
                                        "沙箱 PDF 预览",
                                    ))
                                    .on_click(
                                        move |_, _, cx| {
                                            let _ = sw_pdf.update(cx, |this, cx| {
                                                if let Ok((fname, bytes)) = this
                                                    .vault
                                                    .load_pdf_bytes_for_preview(&mid_p, &pid_p)
                                                {
                                                    let dark = this.settings.dark_html_adapt;
                                                    let vw = this.last_reader_viewport_w;
                                                    if let Ok(pdf_res) = this
                                                        .supervisor
                                                        .lock()
                                                        .expect("supervisor lock")
                                                        .preview_pdf_attachment(
                                                            &crate::worker_client::PdfPreviewJobInput {
                                                                account_id: &aid_p,
                                                                attachment_id: &attid_p,
                                                                filename: &fname,
                                                                raw_pdf: &bytes,
                                                                viewport_width_px: vw,
                                                                scale_factor_milli: 1000,
                                                                dark_mode_adapt: dark,
                                                            },
                                                        )
                                                    {
                                                        this.active_pdf_preview =
                                                            Some((mid_p.clone(), pdf_res));
                                                        cx.notify();
                                                    }
                                                }
                                            });
                                        },
                                    ),
                                );
                            }
                            m
                        })
                        .child(lucide_icon(ICON_PAPERCLIP, p.sp(13.0), p.text_secondary))
                        .child(render_attachment_chip(p, lang, att))
                        .child(scan_btn)
                        .when(!is_infected, |d| {
                            d.child(
                                div()
                                    .id(("att-save-as", idx))
                                    .px(p.sp(7.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(p.border_subtle)
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(4.0))
                                    .text_size(p.sp(11.0))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.save_attachment_via_dialog(
                                            &msg_id_save,
                                            &part_id_save,
                                            cx,
                                        );
                                    }))
                                    .child(lucide_icon(ICON_DOWNLOAD, p.sp(12.0), p.accent))
                                    .child(tr(lang, "Save As…", "另存为…")),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(p.sp(4.0))
                                .when(is_infected, |d| {
                                    d.child(lucide_icon(
                                        ICON_SHIELD_ALERT,
                                        p.sp(12.0),
                                        p.status_danger,
                                    ))
                                })
                                .child(action_btn),
                        )
                        .when(is_ics && !is_infected, |d| {
                            let mid_i = msg_id_pim.clone();
                            let pid_i = part_id_pim.clone();
                            d.child(
                                div()
                                    .id(("att-import-ics", idx))
                                    .px(p.sp(7.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_sm)
                                    .bg(p.selected)
                                    .border_1()
                                    .border_color(p.accent)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.import_ics_attachment_action(&mid_i, &pid_i, cx);
                                    }))
                                    .child(tr(lang, "Import Calendar", "导入日历")),
                            )
                        })
                        .when(is_vcf && !is_infected, |d| {
                            let mid_v = msg_id_pim.clone();
                            let pid_v = part_id_pim.clone();
                            d.child(
                                div()
                                    .id(("att-import-vcf", idx))
                                    .px(p.sp(7.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_sm)
                                    .bg(p.selected)
                                    .border_1()
                                    .border_color(p.accent)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.import_vcf_attachment_action(&mid_v, &pid_v, cx);
                                    }))
                                    .child(tr(lang, "Import Contact", "导入联系人")),
                            )
                        })
                        .when(is_pdf && !is_infected, |d| {
                            d.child(
                                div()
                                    .id(("att-pdf-preview", idx))
                                    .px(p.sp(7.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_sm)
                                    .bg(p.selected)
                                    .border_1()
                                    .border_color(p.accent)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        match this.vault.load_pdf_bytes_for_preview(
                                            &msg_id_pdf,
                                            &part_id_pdf,
                                        ) {
                                            Ok((fname, bytes)) => {
                                                let dark = this.settings.dark_html_adapt;
                                                let vw = this.last_reader_viewport_w;
                                                let res = this
                                                    .supervisor
                                                    .lock()
                                                    .expect("supervisor lock")
                                                    .preview_pdf_attachment(
                                                        &crate::worker_client::PdfPreviewJobInput {
                                                            account_id: &acct_id_pdf,
                                                            attachment_id: &att_id_pdf,
                                                            filename: &fname,
                                                            raw_pdf: &bytes,
                                                            viewport_width_px: vw,
                                                            scale_factor_milli: 1000,
                                                            dark_mode_adapt: dark,
                                                        },
                                                    );
                                                match res {
                                                    Ok(pdf_res) => {
                                                        this.status_note = format!(
                                                            "Sandboxed PDF preview: {} page(s), {} stripped threats",
                                                            pdf_res.result.page_count,
                                                            pdf_res.result.stripped_threats.len()
                                                        );
                                                        this.active_pdf_preview =
                                                            Some((msg_id_pdf.clone(), pdf_res));
                                                    }
                                                    Err(e) => {
                                                        this.status_note =
                                                            format!("Sandboxed PDF preview error: {e}");
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                this.status_note = e;
                                            }
                                        }
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Sandbox Preview", "沙箱预览")),
                            )
                        }),
                );
            }
            Some(tray)
        };

        let notice_text: Option<(BadgeTone, String)> = if circuit_tripped {
            Some((
                BadgeTone::Danger,
                tr(
                    lang,
                    "Per-message circuit breaker tripped after 2 worker crashes/timeouts; plain text locked.",
                    "渲染子进程连续崩溃/超时 2 次，已触发单封熔断并锁定为安全纯文本。",
                )
                .to_owned(),
            ))
        } else if let Some(err) = active_render.and_then(|r| r.worker_error.as_ref()) {
            Some((
                BadgeTone::Warning,
                if lang.is_zh() {
                    format!("渲染进程已降级（{err}）；当前显示第一阶段安全纯文本。")
                } else {
                    format!("Worker fallback active ({err}); showing Stage 1 plain text.")
                },
            ))
        } else if let Some(s2) = stage2 {
            match s2.stage {
                RenderStage::PlainTextEscapeHatch { reason } => {
                    let text = match reason {
                        EscapeHatchReason::SandboxFailClosed => tr(
                            lang,
                            "Stage 1 Plain-Text Escape Hatch active: OS worker sandbox unavailable (Fail-Closed).",
                            "已启用纯文本安全降级通道：系统沙箱不可用（默认拒绝渲染 HTML）。",
                        ),
                        EscapeHatchReason::HtmlTooLarge => tr(
                            lang,
                            "Plain-Text Escape Hatch: HTML exceeded 24 MiB pre-scan limit.",
                            "纯文本安全降级：HTML 超过 24 MiB 预扫描上限。",
                        ),
                        EscapeHatchReason::NestingTooDeep => tr(
                            lang,
                            "Plain-Text Escape Hatch: DOM depth exceeded 96 limit.",
                            "纯文本安全降级：DOM 嵌套深度超过 96 层上限。",
                        ),
                        EscapeHatchReason::TagsExceeded => tr(
                            lang,
                            "Plain-Text Escape Hatch: Tag/CSS limit exceeded pre-scan budget.",
                            "纯文本安全降级：标签/CSS 数量超过预扫描预算。",
                        ),
                    };
                    Some((BadgeTone::Warning, text.to_owned()))
                }
                RenderStage::SanitizedHtmlTiles if self.prefer_plain_text => Some((
                    BadgeTone::Info,
                    tr(
                        lang,
                        "Viewing Stage 1 Plain Text by user toggle (Sanitized HTML tiles available).",
                        "当前按用户切换显示第一阶段纯文本（安全 HTML 视图可用）。",
                    )
                    .to_owned(),
                )),
                RenderStage::SanitizedHtmlTiles => None,
            }
        } else if self.render_in_flight {
            let msg_loading_remote = msg.raw_blob_uuid.is_none() && msg.uid.is_some();
            Some((
                BadgeTone::Info,
                if msg_loading_remote {
                    tr(
                        lang,
                        "Fetching encrypted body from IMAP & rendering via sandboxed Worker...",
                        "正在从 IMAP 拉取加密正文并通过沙箱渲染进程处理...",
                    )
                    .to_owned()
                } else {
                    tr(
                        lang,
                        "Worker parsing Stage 1 / Stage 2 via sealed RO SHM...",
                        "沙箱进程正在通过只读共享内存解析邮件...",
                    )
                    .to_owned()
                },
            ))
        } else {
            None
        };

        let show_html_tiles = !self.prefer_plain_text
            && active_render.is_some_and(|r| {
                r.stage2.stage == RenderStage::SanitizedHtmlTiles && !r.tiles.is_empty()
            });

        let paper_bg = if self.is_dark && (!show_html_tiles || self.settings.dark_html_adapt) {
            p.reader
        } else {
            p.paper
        };
        let mut paper_card = div()
            .w_full()
            .p(p.sp(16.0))
            .rounded(p.r_md)
            .bg(paper_bg)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .gap(p.sp(8.0));

        let find_q_lower = self.find_in_page_query.trim().to_ascii_lowercase();
        let matched_boxes: Vec<mail_core::ipc::TextSpanBox> = if !find_q_lower.is_empty() {
            stage2
                .map(|s| {
                    s.text_boxes
                        .iter()
                        .filter(|tb| tb.text.to_ascii_lowercase().contains(&find_q_lower))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let active_match_idx = if matched_boxes.is_empty() {
            0
        } else {
            self.find_match_idx % matched_boxes.len()
        };

        let find_bar: Option<Div> = if self.find_in_page_open {
            let copy_text = matched_boxes
                .get(active_match_idx)
                .map(|b| b.text.clone())
                .unwrap_or_default();
            let match_total = matched_boxes.len();
            Some(
                div()
                    .px(p.sp(10.0))
                    .py(p.sp(6.0))
                    .rounded(p.r_md)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                Input::new(&self.find_input)
                                    .small()
                                    .appearance(false)
                                    .bordered(false),
                            ),
                    )
                    .when(!self.find_in_page_query.is_empty(), |d| {
                        d.child(
                            div()
                                .text_size(p.sp(11.0))
                                .text_color(p.accent)
                                .child(if match_total > 0 {
                                    format!(
                                        "{}/{} overlay match(es)",
                                        active_match_idx + 1,
                                        match_total
                                    )
                                } else {
                                    "0 overlay match(es)".to_owned()
                                }),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .gap(p.sp(6.0))
                            .when(match_total > 1, |d| {
                                d.child(
                                    div()
                                        .id("btn-find-prev")
                                        .px(p.sp(6.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.find_match_idx = (this.find_match_idx + match_total
                                                - 1)
                                                % match_total;
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Prev", "上一个")),
                                )
                                .child(
                                    div()
                                        .id("btn-find-next")
                                        .px(p.sp(6.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.find_match_idx =
                                                (this.find_match_idx + 1) % match_total;
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Next", "下一个")),
                                )
                            })
                            .when(!copy_text.is_empty(), |d| {
                                d.child(
                                    div()
                                        .id("btn-copy-find-hit")
                                        .px(p.sp(8.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_text.clone(),
                                            ));
                                            this.status_note =
                                                "Copied matched text span to clipboard".to_owned();
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Copy Match", "复制匹配")),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-close-find")
                                    .px(p.sp(6.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.close_find_in_page(window, cx);
                                    }))
                                    .child("Esc"),
                            ),
                    ),
            )
        } else {
            None
        };

        let active_decrypted = self
            .decrypted_pgp_report
            .as_ref()
            .and_then(|(mid, rep)| (mid == &msg.id).then_some(rep));
        if let Some(dec) = active_decrypted {
            paper_card = paper_card.child(
                div()
                    .text_size(p.sp(13.5))
                    .line_height(p.sp(21.0))
                    .text_color(p.text_primary)
                    .child(dec.plain_body.clone()),
            );
        } else if show_html_tiles {
            if let Some(res) = active_render {
                let total_h = res.stage2.document_height_px.max(1) as f32;
                let tile_w = res
                    .tiles
                    .first()
                    .map(|t| t.meta.width_px as f32)
                    .unwrap_or(720.0);
                let (_, _, hl_border) = p.badge_colors(BadgeTone::Warning);
                let mut find_bg = p.status_warning;
                find_bg.a = 0.28;
                let mut sel_bg = p.accent;
                sel_bg.a = 0.22;

                let sel_range = self.selected_text_box_range.map(|(a, b)| (a.min(b), a.max(b)));
                let selected_copy_preview =
                    extract_selected_text_boxes_text(&res.stage2.text_boxes, sel_range);

                let mut tile_stack = div()
                    .id("html-tile-stack")
                    .relative()
                    .flex()
                    .flex_col()
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            if this.selecting_text_boxes {
                                this.selecting_text_boxes = false;
                                cx.notify();
                            }
                        }),
                    );
                for tile in &res.tiles {
                    tile_stack = tile_stack.child(
                        img(tile.image.clone())
                            .w(px(tile.meta.width_px as f32))
                            .h(px(tile.meta.height_px as f32)),
                    );
                }

                // Zero-reraster selectable text overlay hitboxes from `stage2.text_boxes`.
                for (tb_idx, tb) in res.stage2.text_boxes.iter().enumerate() {
                    if tb.bounds.width <= 0.0 || tb.bounds.height <= 0.0 {
                        continue;
                    }
                    let is_selected = sel_range.is_some_and(|(lo, hi)| tb_idx >= lo && tb_idx <= hi);
                    tile_stack = tile_stack.child(
                        div()
                            .id(("tile-textbox", tb_idx))
                            .absolute()
                            .left(px(tb.bounds.x * tile_w))
                            .top(px(tb.bounds.y * total_h))
                            .w(px((tb.bounds.width * tile_w).max(12.0)))
                            .h(px((tb.bounds.height * total_h).max(14.0)))
                            .rounded(p.r_sm)
                            .cursor_text()
                            .when(is_selected, |d| d.bg(sel_bg))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.focus_region = FocusRegion::ReaderPane;
                                    this.selecting_text_boxes = true;
                                    this.selected_text_box_range = Some((tb_idx, tb_idx));
                                    cx.notify();
                                }),
                            )
                            .on_mouse_move(cx.listener(move |this, _, _, cx| {
                                if this.selecting_text_boxes {
                                    if let Some((anchor, prev)) = this.selected_text_box_range {
                                        if prev != tb_idx {
                                            this.selected_text_box_range = Some((anchor, tb_idx));
                                            cx.notify();
                                        }
                                    }
                                }
                            }))
                            .on_mouse_up(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.selecting_text_boxes = false;
                                    cx.notify();
                                }),
                            ),
                    );
                }

                // Zero-reraster Find-in-page highlights.
                for (m_idx, tb) in matched_boxes.iter().enumerate() {
                    let is_active_match = m_idx == active_match_idx;
                    tile_stack = tile_stack.child(
                        div()
                            .absolute()
                            .left(px(tb.bounds.x * tile_w))
                            .top(px(tb.bounds.y * total_h))
                            .w(px((tb.bounds.width * tile_w).max(24.0)))
                            .h(px((tb.bounds.height * total_h).max(16.0)))
                            .rounded(p.r_sm)
                            .bg(find_bg)
                            .when(is_active_match, |d| {
                                d.border_2().border_color(p.accent)
                            })
                            .when(!is_active_match, |d| {
                                d.border_1().border_color(hl_border)
                            }),
                    );
                }

                // Direct tile-coordinate link hitboxes (anti-tracking confirm + live hover bubble).
                let mut missing_geom_links = Vec::new();
                for (idx, link) in res.stage2.links.iter().enumerate() {
                    if link.bounds.width <= 0.0 || link.bounds.height <= 0.0 {
                        missing_geom_links.push((idx, link));
                        continue;
                    }
                    let link_hover = link.clone();
                    let link_click = link.clone();
                    tile_stack = tile_stack.child(
                        div()
                            .id(("tile-link-hit", idx))
                            .absolute()
                            .left(px(link.bounds.x * tile_w))
                            .top(px(link.bounds.y * total_h))
                            .w(px((link.bounds.width * tile_w).max(20.0)))
                            .h(px((link.bounds.height * total_h).max(16.0)))
                            .rounded(p.r_sm)
                            .cursor_pointer()
                            .hover(|s| s.border_b_1().border_color(p.accent))
                            .on_hover(cx.listener(move |this, hovered, _, cx| {
                                if *hovered {
                                    this.hovered_link = Some(link_hover.clone());
                                } else if this
                                    .hovered_link
                                    .as_ref()
                                    .is_some_and(|h| h.href == link_hover.href)
                                {
                                    this.hovered_link = None;
                                }
                                cx.notify();
                            }))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.hovered_link = Some(link_click.clone());
                                this.confirm_link_target = Some(link_click.clone());
                                cx.notify();
                            })),
                    );
                }

                if !selected_copy_preview.is_empty() {
                    let preview_clone = selected_copy_preview.clone();
                    paper_card = paper_card.child(
                        div()
                            .px(p.sp(10.0))
                            .py(p.sp(5.0))
                            .rounded(p.r_md)
                            .bg(p.selected)
                            .border_1()
                            .border_color(p.accent)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_primary)
                                    .child(format!("Selected: {}", preview_clone)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(p.sp(6.0))
                                    .child(
                                        div()
                                            .id("btn-copy-selected-tiles")
                                            .px(p.sp(8.0))
                                            .py(p.sp(2.0))
                                            .rounded(p.r_sm)
                                            .bg(p.accent)
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_on_accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    preview_clone.clone(),
                                                ));
                                                this.status_note =
                                                    "Copied selected HTML text to clipboard"
                                                        .to_owned();
                                                cx.notify();
                                            }))
                                            .child(tr(lang, "Copy (Ctrl+C)", "复制 (Ctrl+C)")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-clear-selected-tiles")
                                            .px(p.sp(6.0))
                                            .py(p.sp(2.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.selected_text_box_range = None;
                                                this.selecting_text_boxes = false;
                                                cx.notify();
                                            }))
                                            .child(tr(lang, "Clear", "清除")),
                                    ),
                            ),
                    );
                }

                paper_card = paper_card.child(tile_stack);

                // Omit legacy bottom link bar whenever all links have valid tile geometry.
                if !missing_geom_links.is_empty() {
                    let mut links_bar = div()
                        .pt(p.sp(8.0))
                        .border_t_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .flex_wrap()
                        .gap(p.sp(6.0));
                    for (idx, link) in missing_geom_links {
                        let link_hover = link.clone();
                        let link_click = link.clone();
                        let collapsed_text: String = link
                            .display_text
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ");
                        let chip_text = if collapsed_text.is_empty() {
                            let insp =
                                mail_security::url_guard::inspect_outbound_link(&link.href, "");
                            if !insp.host_display.is_empty() {
                                insp.host_display
                            } else {
                                insp.safe_display_url
                            }
                        } else {
                            collapsed_text
                        };
                        links_bar = links_bar.child(
                            div()
                                .id(("link-hit-fallback", idx))
                                .max_w(p.sp(320.0))
                                .px(p.sp(8.0))
                                .py(p.sp(3.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .border_1()
                                .border_color(p.border_subtle)
                                .text_size(p.sp(11.0))
                                .text_color(p.accent)
                                .truncate()
                                .cursor_pointer()
                                .hover(|s| s.bg(p.accent_subtle).border_color(p.accent))
                                .on_hover(cx.listener(move |this, hovered, _, cx| {
                                    if *hovered {
                                        this.hovered_link = Some(link_hover.clone());
                                    } else if this
                                        .hovered_link
                                        .as_ref()
                                        .is_some_and(|h| h.href == link_hover.href)
                                    {
                                        this.hovered_link = None;
                                    }
                                    cx.notify();
                                }))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.hovered_link = Some(link_click.clone());
                                    this.confirm_link_target = Some(link_click.clone());
                                    cx.notify();
                                }))
                                .child(format!(
                                    "{} #{}: {}",
                                    tr(lang, "Link", "链接"),
                                    idx + 1,
                                    chip_text
                                )),
                        );
                    }
                    paper_card = paper_card.child(links_bar);
                }
            }
        } else {
            let body_text = stage1
                .map(|s| s.plain_text.clone())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| msg.preview.clone());
            if self.render_in_flight && active_render.is_none() {
                let over_3s = self
                    .render_started_at
                    .is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(3));
                let (ibg, ifg, ibdr) = p.badge_colors(BadgeTone::Info);
                paper_card = paper_card.child(
                    div()
                        .px(p.sp(10.0))
                        .py(p.sp(5.0))
                        .rounded(p.r_sm)
                        .bg(ibg)
                        .border_1()
                        .border_color(ibdr)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(p.sp(8.0))
                        .child(
                            div()
                                .text_size(p.sp(11.5))
                                .text_color(ifg)
                                .child(tr(
                                    lang,
                                    "Stage 1 plain text preview · Rendering HTML in isolated sandbox…",
                                    "第一阶段纯文本预览 · 正在隔离沙箱中渲染 HTML…",
                                )),
                        )
                        .when(over_3s, |d| {
                            d.child(
                                div()
                                    .id("btn-keep-plain-slow")
                                    .px(p.sp(8.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.prefer_plain_text = true;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Keep Plain Text", "保持纯文本")),
                            )
                        }),
                );
            }

            let plain_lines: Vec<String> = split_plain_text_lines_bounded(&body_text, 4000);
            let sel_range = self
                .selected_text_box_range
                .map(|(a, b)| (a.min(b), a.max(b)));
            let selected_plain_preview = sel_range
                .map(|(lo, hi)| {
                    plain_lines
                        .iter()
                        .enumerate()
                        .filter(|(idx, _)| *idx >= lo && *idx <= hi)
                        .map(|(_, l)| l.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            if !selected_plain_preview.trim().is_empty() {
                let copy_txt = selected_plain_preview.clone();
                let one_line_preview: String = selected_plain_preview
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                paper_card = paper_card.child(
                    div()
                        .px(p.sp(10.0))
                        .py(p.sp(5.0))
                        .rounded(p.r_md)
                        .bg(p.selected)
                        .border_1()
                        .border_color(p.accent)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(p.sp(8.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(p.sp(11.5))
                                .text_color(p.text_primary)
                                .child(format!(
                                    "{}: {}",
                                    tr(lang, "Selected", "已选中"),
                                    one_line_preview
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(p.sp(6.0))
                                .child(
                                    div()
                                        .id("btn-copy-selected-plain")
                                        .px(p.sp(8.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.accent)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_on_accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_txt.clone(),
                                            ));
                                            this.status_note = tr(
                                                this.settings.language,
                                                "Copied selected text to clipboard",
                                                "已复制选中文本到剪贴板",
                                            )
                                            .to_owned();
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Copy (Ctrl+C)", "复制 (Ctrl+C)")),
                                )
                                .child(
                                    div()
                                        .id("btn-clear-selected-plain")
                                        .px(p.sp(6.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_sm)
                                        .bg(p.subtle_fill)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_secondary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.selected_text_box_range = None;
                                            this.selecting_text_boxes = false;
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Clear", "清除")),
                                ),
                        ),
                );
            }

            let sel_bg = p.accent_subtle;
            let (find_bg, _, _) = p.badge_colors(BadgeTone::Warning);
            let link_style = HighlightStyle {
                color: Some(p.accent),
                underline: Some(UnderlineStyle {
                    thickness: px(1.0),
                    color: Some(p.accent),
                    wavy: false,
                }),
                ..Default::default()
            };
            let mut plain_col = div()
                .id("plain-text-body-col")
                .w_full()
                .flex()
                .flex_col()
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        if this.selecting_text_boxes {
                            this.selecting_text_boxes = false;
                            cx.notify();
                        }
                    }),
                );

            for (line_idx, line) in plain_lines.into_iter().enumerate() {
                let is_selected = sel_range.is_some_and(|(lo, hi)| line_idx >= lo && line_idx <= hi);
                let is_find_match = !find_q_lower.is_empty()
                    && line.to_ascii_lowercase().contains(&find_q_lower);
                if line.is_empty() {
                    plain_col = plain_col.child(
                        div()
                            .id(("plain-line-empty", line_idx))
                            .w_full()
                            .h(p.sp(12.0))
                            .when(is_selected, |d| d.bg(sel_bg)),
                    );
                    continue;
                }
                let url_ranges = extract_plain_text_url_ranges(&line);
                let line_el: AnyElement = if url_ranges.is_empty() {
                    div()
                        .w_full()
                        .text_size(p.sp(13.5))
                        .line_height(p.sp(21.0))
                        .text_color(p.text_primary)
                        .child(line)
                        .into_any_element()
                } else {
                    let highlights: Vec<(std::ops::Range<usize>, HighlightStyle)> = url_ranges
                        .iter()
                        .map(|(r, _)| (r.clone(), link_style))
                        .collect();
                    let click_ranges: Vec<std::ops::Range<usize>> =
                        url_ranges.iter().map(|(r, _)| r.clone()).collect();
                    let urls_for_hover: Vec<(std::ops::Range<usize>, String)> = url_ranges.clone();
                    let urls_for_click: Vec<String> =
                        url_ranges.into_iter().map(|(_, u)| u).collect();
                    let sw_hover = cx.entity().downgrade();
                    let sw_click = cx.entity().downgrade();
                    let styled = StyledText::new(line).with_highlights(highlights);
                    div()
                        .w_full()
                        .text_size(p.sp(13.5))
                        .line_height(p.sp(21.0))
                        .text_color(p.text_primary)
                        .child(
                            InteractiveText::new(("plain-line-text", line_idx), styled)
                                .on_hover(move |char_idx, _event, _window, cx| {
                                    let hit = char_idx.and_then(|ci| {
                                        urls_for_hover
                                            .iter()
                                            .find(|(r, _)| r.contains(&ci))
                                            .map(|(_, u)| u.clone())
                                    });
                                    let _ = sw_hover.update(cx, |this, cx| {
                                        if let Some(href) = hit {
                                            let already = this
                                                .hovered_link
                                                .as_ref()
                                                .is_some_and(|h| h.href == href);
                                            if !already {
                                                this.hovered_link =
                                                    Some(plain_url_link_target(href));
                                                cx.notify();
                                            }
                                        } else if this.hovered_link.as_ref().is_some_and(|h| {
                                            urls_for_hover.iter().any(|(_, u)| u == &h.href)
                                        }) {
                                            this.hovered_link = None;
                                            cx.notify();
                                        }
                                    });
                                })
                                .on_click(click_ranges, move |range_idx, _window, cx| {
                                    if let Some(href) = urls_for_click.get(range_idx).cloned() {
                                        let target = plain_url_link_target(href);
                                        let _ = sw_click.update(cx, |this, cx| {
                                            this.selecting_text_boxes = false;
                                            this.hovered_link = Some(target.clone());
                                            this.confirm_link_target = Some(target);
                                            cx.notify();
                                        });
                                    }
                                }),
                        )
                        .into_any_element()
                };

                plain_col = plain_col.child(
                    div()
                        .id(("plain-line-row", line_idx))
                        .w_full()
                        .px(p.sp(3.0))
                        .rounded(p.r_sm)
                        .cursor_text()
                        .when(is_selected, |d| d.bg(sel_bg))
                        .when(!is_selected && is_find_match, |d| d.bg(find_bg))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.focus_region = FocusRegion::ReaderPane;
                                this.selecting_text_boxes = true;
                                this.selected_text_box_range = Some((line_idx, line_idx));
                                cx.notify();
                            }),
                        )
                        .on_mouse_move(cx.listener(move |this, _, _, cx| {
                            if this.selecting_text_boxes {
                                if let Some((anchor, prev)) = this.selected_text_box_range {
                                    if prev != line_idx {
                                        this.selected_text_box_range = Some((anchor, line_idx));
                                        cx.notify();
                                    }
                                }
                            }
                        }))
                        .on_mouse_up(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.selecting_text_boxes = false;
                                cx.notify();
                            }),
                        )
                        .child(line_el),
                );
            }

            paper_card = paper_card.child(plain_col);
        }

        let layer7_reply = div()
            .p(p.sp(10.0))
            .rounded(p.r_md)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(p.sp(8.0))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .id("btn-bottom-quick-reply")
                            .px(p.sp(10.0))
                            .py(p.sp(5.0))
                            .rounded(p.r_md)
                            .bg(p.accent)
                            .text_size(p.sp(12.0))
                            .text_color(p.text_on_accent)
                            .flex()
                            .items_center()
                            .gap(p.sp(5.0))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_reply_composer(false, window, cx);
                            }))
                            .child(lucide_icon(ICON_REPLY, p.sp(13.0), p.text_on_accent))
                            .child(if lang.is_zh() {
                                format!("回复 {}", msg.sender_address)
                            } else {
                                format!("Reply to {}", msg.sender_address)
                            }),
                    )
                    .child(
                        div()
                            .id("btn-bottom-reply-all")
                            .px(p.sp(9.0))
                            .py(p.sp(5.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_primary)
                            .flex()
                            .items_center()
                            .gap(p.sp(4.0))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_reply_composer(true, window, cx);
                            }))
                            .child(lucide_icon(ICON_REPLY, p.sp(12.0), p.text_secondary))
                            .child(tr(lang, "Reply All", "全部回复")),
                    )
                    .child(
                        div()
                            .id("btn-bottom-forward")
                            .px(p.sp(9.0))
                            .py(p.sp(5.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_primary)
                            .flex()
                            .items_center()
                            .gap(p.sp(4.0))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_forward_composer(window, cx);
                            }))
                            .child(lucide_icon(ICON_FORWARD, p.sp(12.0), p.text_secondary))
                            .child(tr(lang, "Forward", "转发")),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_tertiary)
                            .child(if lang.is_zh() {
                                format!(
                                    "渲染视口 {}px · 匿名 UTC + EXIF 剥离",
                                    self.last_reader_viewport_w
                                )
                            } else {
                                format!(
                                    "Render Viewport {}px · Anon UTC + EXIF Strip",
                                    self.last_reader_viewport_w
                                )
                            }),
                    )
                    .when(!self.status_note.trim().is_empty(), |d| {
                        d.child(
                            div()
                                .text_size(p.sp(11.0))
                                .text_color(p.text_secondary)
                                .child(self.status_note.clone()),
                        )
                    }),
            );

        let pgp_audit_banner: Option<Div> = active_decrypted.map(|dec| {
            let (sig_tone, sig_label) = match &dec.signature_status {
                SignatureAuditStatus::Verified {
                    signer_email,
                    signer_fingerprint,
                } => (
                    BadgeTone::Success,
                    if lang.is_zh() {
                        format!(
                            "OpenPGP 签名已验证：{signer_email}（{}）",
                            &signer_fingerprint[..signer_fingerprint.len().min(16)]
                        )
                    } else {
                        format!(
                            "OpenPGP Signed & Verified: {signer_email} ({})",
                            &signer_fingerprint[..signer_fingerprint.len().min(16)]
                        )
                    },
                ),
                SignatureAuditStatus::UnknownKey { signer_fingerprint } => (
                    BadgeTone::Warning,
                    if lang.is_zh() {
                        format!(
                            "OpenPGP 未知签名者密钥：{}",
                            &signer_fingerprint[..signer_fingerprint.len().min(16)]
                        )
                    } else {
                        format!(
                            "OpenPGP Unknown Signer Key: {}",
                            &signer_fingerprint[..signer_fingerprint.len().min(16)]
                        )
                    },
                ),
                SignatureAuditStatus::Invalid { reason } => (
                    BadgeTone::Danger,
                    if lang.is_zh() {
                        format!("OpenPGP 签名无效：{reason}")
                    } else {
                        format!("OpenPGP Signature INVALID: {reason}")
                    },
                ),
                SignatureAuditStatus::Unsigned => (
                    BadgeTone::Warning,
                    tr(
                        lang,
                        "OpenPGP Encrypted (Unsigned)",
                        "OpenPGP 已加密（未签名）",
                    )
                    .to_owned(),
                ),
            };
            let (sbg, sfg, sbdr) = p.badge_colors(sig_tone);
            let mut banner = div()
                .p(p.sp(10.0))
                .rounded(p.r_md)
                .bg(sbg)
                .border_1()
                .border_color(sbdr)
                .flex()
                .flex_col()
                .gap(p.sp(4.0))
                .child(
                    div()
                        .text_size(p.sp(12.0))
                        .text_color(sfg)
                        .child(sig_label),
                );
            if let Some(psub) = &dec.protected_headers.protected_subject {
                banner = banner.child(
                    div()
                        .text_size(p.sp(11.5))
                        .text_color(p.text_primary)
                        .child(format!(
                            "RFC 9788 Protected Subject: {psub}{}",
                            if dec.protected_headers.outer_header_mismatch {
                                " [WARNING: Outer header mismatch spoof detected!]"
                            } else {
                                ""
                            }
                        )),
                );
            }
            banner
        });

        let active_pdf_card: Option<Div> = self
            .active_pdf_preview
            .as_ref()
            .and_then(|(mid, res)| (mid == &msg.id).then_some(res))
            .map(|pdf_res| {
                let has_threats = !pdf_res.result.stripped_threats.is_empty();
                let (tbg, tfg, tbdr) = p.badge_colors(if has_threats {
                    BadgeTone::Warning
                } else {
                    BadgeTone::Success
                });
                let mut card = div()
                    .p(p.sp(12.0))
                    .rounded(p.r_md)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .flex_col()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(p.sp(12.5))
                                    .text_color(p.text_primary)
                                    .child(if lang.is_zh() {
                                        format!(
                                            "沙箱 PDF 预览（PDF {} · {} 页 · {}：{}）",
                                            pdf_res.result.pdf_version,
                                            pdf_res.result.page_count,
                                            mail_core::presentation::sandbox_status_label(
                                                lang,
                                                pdf_res.sandbox
                                            ),
                                            pdf_res.sandbox_detail
                                        )
                                    } else {
                                        format!(
                                            "Sandboxed PDF Preview (PDF {} · {} page(s) · {}: {})",
                                            pdf_res.result.pdf_version,
                                            pdf_res.result.page_count,
                                            mail_core::presentation::sandbox_status_label(
                                                lang,
                                                pdf_res.sandbox
                                            ),
                                            pdf_res.sandbox_detail
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-close-pdf-preview")
                                    .px(p.sp(7.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.active_pdf_preview = None;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Close", "关闭")),
                            ),
                    )
                    .child(
                        div()
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_sm)
                            .bg(tbg)
                            .border_1()
                            .border_color(tbdr)
                            .text_size(p.sp(11.0))
                            .text_color(tfg)
                            .child(if has_threats {
                                if lang.is_zh() {
                                    format!(
                                        "已剥离危险 PDF 主动内容：{}",
                                        pdf_res.result.stripped_threats.join(", ")
                                    )
                                } else {
                                    format!(
                                        "Stripped Active PDF Threats: {}",
                                        pdf_res.result.stripped_threats.join(", ")
                                    )
                                }
                            } else {
                                tr(
                                    lang,
                                    "Active PDF Threats: None detected (sandboxed)",
                                    "危险 PDF 主动内容：未检测到（沙箱隔离）",
                                )
                                .to_owned()
                            }),
                    );
                if !pdf_res.tiles.is_empty() {
                    let mut stack = div().flex().flex_col();
                    for tile in &pdf_res.tiles {
                        stack = stack.child(
                            img(tile.image.clone())
                                .w(px(tile.meta.width_px as f32))
                                .h(px(tile.meta.height_px as f32)),
                        );
                    }
                    card = card.child(stack);
                } else {
                    card = card.child(
                        div()
                            .p(p.sp(8.0))
                            .rounded(p.r_sm)
                            .bg(p.paper)
                            .text_size(p.sp(12.0))
                            .text_color(p.text_primary)
                            .child(pdf_res.result.extracted_text.clone()),
                    );
                }
                card
            });

        let move_popover: Option<Div> = if self.show_move_popover {
            let drag_accts = vec![msg.account_id.clone()];
            let mid_move = msg.id.clone();
            let aid_move = msg.account_id.clone();
            let subj_move = msg.subject.clone();
            let mut row_list = div()
                .p(p.sp(10.0))
                .rounded(p.r_md)
                .bg(p.raised)
                .border_1()
                .border_color(p.accent)
                .flex()
                .flex_wrap()
                .items_center()
                .gap(p.sp(6.0))
                .child(
                    div()
                        .text_size(p.sp(11.5))
                        .text_color(p.text_secondary)
                        .child(tr(lang, "Move to folder:", "移动到文件夹：")),
                );
            for (fidx, folder) in self.folders.iter().enumerate() {
                if folder.id == self.active_folder_id
                    || can_drop_messages_to_folder(&drag_accts, folder).is_err()
                {
                    continue;
                }
                let target_fid = folder.id.clone();
                let target_lbl = mail_core::presentation::localized_folder_label(
                    lang,
                    folder.kind,
                    &folder.label,
                );
                let mid_c = mid_move.clone();
                let aid_c = aid_move.clone();
                let sub_c = subj_move.clone();
                row_list = row_list.child(
                    div()
                        .id(("move-folder-opt", fidx))
                        .px(p.sp(8.0))
                        .py(p.sp(3.0))
                        .rounded(p.r_sm)
                        .bg(p.subtle_fill)
                        .border_1()
                        .border_color(p.border_subtle)
                        .text_size(p.sp(11.0))
                        .text_color(p.text_primary)
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Ok(Some(prev_folder)) =
                                this.vault.move_message_folder(&aid_c, &mid_c, &target_fid)
                            {
                                this.action_toast_gen = this.action_toast_gen.saturating_add(1);
                                let gen = this.action_toast_gen;
                                let toast = if this.settings.language.is_zh() {
                                    format!("已移至 {target_lbl}：{sub_c}")
                                } else {
                                    format!("Moved to {target_lbl}: {sub_c}")
                                };
                                this.undo_action_toast = Some((
                                    mid_c.clone(),
                                    prev_folder,
                                    toast,
                                    gen,
                                ));
                                this.status_note = if this.settings.language.is_zh() {
                                    format!("已将 `{sub_c}` 移至 {target_lbl}（8 秒可撤销）")
                                } else {
                                    format!("Moved `{sub_c}` to {target_lbl} (8s Undo)")
                                };
                                this.reload_messages_from_vault(cx);
                            }
                            this.show_move_popover = false;
                            cx.notify();
                        }))
                        .child(mail_core::presentation::localized_folder_label(
                            lang,
                            folder.kind,
                            &folder.label,
                        )),
                );
            }
            Some(row_list)
        } else {
            None
        };

        div()
            .id("reader-scroll")
            .relative()
            .w_full()
            .h_full()
            .min_w_0()
            .bg(p.reader)
            .flex()
            .flex_col()
            .child(layer1_toolbar)
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(
                        div()
                            .id("reader-body-scroll")
                            .overflow_y_scroll()
                            .track_scroll(&self.reader_scroll_handle)
                            .w_full()
                            .h_full()
                            .p(p.sp(18.0))
                            .pr(p.sp(22.0))
                            .flex()
                            .flex_col()
                            .gap(p.sp(12.0))
                            .child(layer2_subject)
                            .child(layer3_sender)
                            .children(pgp_audit_banner)
                            .children(active_pdf_card)
                            .children(move_popover)
                            .children(remote_urls_popover)
                            .children(whitelist_popover)
                            .children(find_bar)
                            .children(layer4_attachments)
                            .when_some(notice_text, |d, (tone, txt)| {
                                let (bg, fg, border) = p.badge_colors(tone);
                                d.child(
                                    div()
                                        .px(p.sp(10.0))
                                        .py(p.sp(6.0))
                                        .rounded(p.r_md)
                                        .bg(bg)
                                        .border_1()
                                        .border_color(border)
                                        .text_size(p.sp(12.0))
                                        .text_color(fg)
                                        .child(txt),
                                )
                            })
                            .child(paper_card)
                            .child(layer7_reply),
                    )
                    .child(
                        gpui_component::scroll::Scrollbar::vertical(&self.reader_scroll_handle),
                    ),
            )
            .when_some(self.hovered_link.as_ref(), |d, target| {
                let target_ctx = target.clone();
                let sw_link = cx.entity().downgrade();
                let bubble = render_link_hover_bubble(p, lang, target);
                d.child(
                    div()
                        .id("reader-link-bubble-ctx")
                        .absolute()
                        .occlude()
                        .left(p.sp(14.0))
                        .bottom(p.sp(14.0))
                        .cursor_pointer()
                        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .context_menu(move |menu, _window, _cx| {
                            let sw1 = sw_link.clone();
                            let sw2 = sw_link.clone();
                            let cleaned = mail_security::url_guard::inspect_outbound_link(
                                &target_ctx.href,
                                &target_ctx.display_text,
                            )
                            .safe_display_url;
                            let tgt_inspect = target_ctx.clone();
                            menu.item(
                                PopupMenuItem::new(tr(
                                    lang,
                                    "Copy Cleaned URL",
                                    "复制已清理链接",
                                ))
                                .on_click(move |_, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        cleaned.clone(),
                                    ));
                                    let _ = sw1.update(cx, |this, cx| {
                                        this.status_note = tr(
                                            this.settings.language,
                                            "Copied cleaned URL to clipboard",
                                            "已复制清理后的链接到剪贴板",
                                        )
                                        .to_owned();
                                        cx.notify();
                                    });
                                }),
                            )
                            .item(
                                PopupMenuItem::new(tr(
                                    lang,
                                    "Inspect & Open Link…",
                                    "核验并打开链接…",
                                ))
                                .on_click(move |_, _, cx| {
                                    let _ = sw2.update(cx, |this, cx| {
                                        this.confirm_link_target = Some(tgt_inspect.clone());
                                        cx.notify();
                                    });
                                }),
                            )
                        })
                        .child(bubble),
                )
            })
            .into_any_element()
    }
}

pub(crate) fn split_plain_text_lines_bounded(text: &str, max_lines: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut iter = text.split('\n');
    for raw in iter.by_ref().take(max_lines) {
        lines.push(raw.trim_end_matches('\r').to_owned());
    }
    let rest: Vec<&str> = iter.collect();
    if !rest.is_empty() {
        lines.push(rest.join("\n"));
    }
    lines
}

pub(crate) fn extract_plain_text_url_ranges(text: &str) -> Vec<(std::ops::Range<usize>, String)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < text.len() {
        let rest = &text[offset..];
        let next_pos = ["https://", "http://", "mailto:"]
            .iter()
            .filter_map(|scheme| rest.find(scheme).map(|p| (p, *scheme)))
            .min_by_key(|(p, _)| *p);
        let Some((rel_pos, scheme)) = next_pos else {
            break;
        };
        let start = offset + rel_pos;
        let candidate = &text[start..];
        let mut end_rel = candidate.len();
        for (idx, ch) in candidate.char_indices() {
            if ch.is_whitespace()
                || ch.is_control()
                || matches!(
                    ch,
                    '<' | '>'
                        | '"'
                        | '\''
                        | '`'
                        | '，'
                        | '。'
                        | '；'
                        | '：'
                        | '）'
                        | '】'
                        | '》'
                        | '」'
                        | '』'
                )
            {
                end_rel = idx;
                break;
            }
        }
        let mut end = start + end_rel;
        while end > start {
            let slice = &text[start..end];
            let Some(last) = slice.chars().last() else {
                break;
            };
            if matches!(last, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}') {
                end -= last.len_utf8();
            } else {
                break;
            }
        }
        let url = &text[start..end];
        if url.len() > scheme.len() + 2 {
            out.push((start..end, url.to_owned()));
        }
        offset = (start + end_rel).max(start + scheme.len());
    }
    out
}

fn plain_url_link_target(href: String) -> mail_core::ipc::LinkHitTarget {
    let insp = mail_security::url_guard::inspect_outbound_link(&href, &href);
    mail_core::ipc::LinkHitTarget {
        bounds: mail_core::ipc::NormalizedRect {
            x: 0.0,
            y: 0.0,
            width: 0.0,
            height: 0.0,
        },
        display_text: href.clone(),
        href,
        text_host_mismatch: insp.text_host_mismatch,
        is_homograph_punycode: insp.is_punycode,
    }
}

#[cfg(test)]
mod plain_text_tests {
    use super::*;

    #[test]
    fn extract_plain_text_url_ranges_handles_cjk_and_query_params() {
        let line = "- 来源: https://www.google.com/url?q=https://example.org/docs/guide&source=gmail&sa=E，以及 mailto:test@example.com。";
        let ranges = extract_plain_text_url_ranges(line);
        assert_eq!(ranges.len(), 2);
        assert_eq!(
            ranges[0].1,
            "https://www.google.com/url?q=https://example.org/docs/guide&source=gmail&sa=E"
        );
        assert_eq!(&line[ranges[0].0.clone()], ranges[0].1);
        assert_eq!(ranges[1].1, "mailto:test@example.com");
        assert_eq!(&line[ranges[1].0.clone()], ranges[1].1);
    }
}
