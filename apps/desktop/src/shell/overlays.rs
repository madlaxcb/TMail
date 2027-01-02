use super::{
    AttachmentOpenCheckModalState, PendingAttachmentActionKind, PendingSaveConfirmation, TmailShell,
};
use crate::command_palette::{build_filtered_palette_items, render_command_palette};
use crate::icons::{ICON_LOCK, ICON_MAIL, ICON_SHIELD_CHECK, lucide_icon};
use crate::security_center::SecurityCenterTab;
use crate::shell::ActiveTab;
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, ClipboardItem, Context, Div, Focusable as _, FontWeight, InteractiveElement,
    MouseButton, ParentElement, Stateful, StatefulInteractiveElement, Styled, div,
    prelude::FluentBuilder as _,
};
use mail_core::SandboxStatus;
use mail_core::domain::{OutboundSendStatus, ShortcutScheme};
use mail_core::ipc::LinkHitTarget;
use mail_core::presentation::{BadgeTone, sandbox_status_label, tr};
use mail_protocol::updater::{CURRENT_APP_VERSION, CURRENT_RELEASE_SEQ};
use mail_security::url_guard::inspect_outbound_link;

impl TmailShell {
    pub(crate) fn render_onboarding_banner(&self, p: &TmailPalette, cx: &mut Context<Self>) -> Div {
        let lang = self.settings.language;
        div()
            .w_full()
            .px(p.sp(14.0))
            .py(p.sp(8.0))
            .bg(p.accent_subtle)
            .border_b_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(p.sp(10.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(p.sp(2.0))
                    .child(
                        div()
                            .text_size(p.sp(12.5))
                            .text_color(p.text_primary)
                            .child(tr(
                                lang,
                                "Welcome to Tmail (Zero-Egress Encrypted Workspace)",
                                "欢迎使用 Tmail（零外联加密邮件工作区）",
                            )),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_secondary)
                            .child(tr(
                                lang,
                                "Pick your preferred shortcut scheme or connect an IMAP/JMAP/OAuth2 account at any time.",
                                "可随时选择偏好的快捷键方案，或连接 IMAP / JMAP / OAuth2 账户。",
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .id("onb-key-default")
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(if self.settings.shortcut_scheme == ShortcutScheme::Default {
                                p.accent
                            } else {
                                p.raised
                            })
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(11.0))
                            .text_color(
                                if self.settings.shortcut_scheme == ShortcutScheme::Default {
                                    p.text_on_accent
                                } else {
                                    p.text_primary
                                },
                            )
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings.shortcut_scheme = ShortcutScheme::Default;
                                this.persist_settings();
                                cx.notify();
                            }))
                            .child(tr(lang, "Standard Ctrl Keys", "标准 Ctrl 快捷键")),
                    )
                    .child(
                        div()
                            .id("onb-key-gmail")
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(if self.settings.shortcut_scheme == ShortcutScheme::Gmail {
                                p.accent
                            } else {
                                p.raised
                            })
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(11.0))
                            .text_color(
                                if self.settings.shortcut_scheme == ShortcutScheme::Gmail {
                                    p.text_on_accent
                                } else {
                                    p.text_primary
                                },
                            )
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings.shortcut_scheme = ShortcutScheme::Gmail;
                                this.persist_settings();
                                cx.notify();
                            }))
                            .child(tr(
                                lang,
                                "Gmail Single-Key (c/r/e/#/j/k)",
                                "Gmail 单键模式 (c/r/e/#/j/k)",
                            )),
                    )
                    .child(
                        div()
                            .id("onb-add-acct")
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(p.raised)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(11.0))
                            .text_color(p.text_primary)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.wizard.open = true;
                                this.sync_wizard_inputs(window, cx);
                                this.wizard_inputs
                                    .email
                                    .read(cx)
                                    .focus_handle(cx)
                                    .focus(window, cx);
                                cx.notify();
                            }))
                            .child(tr(lang, "+ Account", "+ 添加账户")),
                    )
                    .child(
                        div()
                            .id("onb-dismiss")
                            .px(p.sp(9.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(p.accent)
                            .text_size(p.sp(11.0))
                            .text_color(p.text_on_accent)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings.onboarding_dismissed = true;
                                this.persist_settings();
                                cx.notify();
                            }))
                            .child(tr(lang, "Dismiss", "知道了")),
                    ),
            )
    }

    pub(crate) fn render_ledger_drawer(&self, p: &TmailPalette, cx: &mut Context<Self>) -> Div {
        let lang = self.settings.language;
        let mut drawer = div()
            .w_full()
            .p(p.sp(12.0))
            .bg(p.raised)
            .border_b_1()
            .border_color(p.border_subtle)
            .rounded(p.r_xl)
            .flex()
            .flex_col()
            .gap(p.sp(6.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .text_color(p.text_primary)
                            .child(format!(
                                "{} · {}",
                                tr(
                                    lang,
                                    "Network Egress Audit Ledger (7-Category Whitelist)",
                                    "网络外联审计账本（7 类白名单）",
                                ),
                                self.vault.posture.detail
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(p.sp(6.0))
                            .child(
                                div()
                                    .id("btn-clear-ledger")
                                    .px(p.sp(8.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = this.vault.clear_outbound_ledger();
                                        this.ledger_entries.clear();
                                        this.ledger_total_count = 0;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Clear", "清空")),
                            )
                            .child(
                                div()
                                    .id("btn-close-ledger")
                                    .px(p.sp(8.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_ledger_popover = false;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Close", "关闭")),
                            ),
                    ),
            );

        if self.ledger_entries.is_empty() {
            drawer = drawer.child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "0 outbound requests recorded (zero-egress mode verified).",
                        "当前已记录 0 次外联请求（已验证零外联模式）。",
                    )),
            );
        } else {
            let mut list_box = div()
                .id("ledger-popover-scroll-list")
                .max_h(p.sp(320.0))
                .overflow_y_scroll()
                .track_scroll(&self.ledger_popover_scroll)
                .flex()
                .flex_col()
                .gap(p.sp(4.0));
            for entry in self.ledger_entries.iter().take(30) {
                list_box = list_box.child(
                    div()
                        .text_size(p.sp(11.5))
                        .text_color(p.text_secondary)
                        .child(if lang.is_zh() {
                            format!(
                                "{} -> {}（{}）[{} 字节]",
                                mail_core::presentation::egress_category_label(lang, entry.category),
                                entry.target_host,
                                entry.reason,
                                entry.bytes_sent
                            )
                        } else {
                            format!(
                                "{} -> {} ({}) [{} bytes]",
                                mail_core::presentation::egress_category_label(lang, entry.category),
                                entry.target_host,
                                entry.reason,
                                entry.bytes_sent
                            )
                        }),
                );
            }
            drawer = drawer.child(list_box);
        }
        let queued = self.vault.list_outbound_queue(None, 10).unwrap_or_default();
        let has_retryable_outbound = queued.iter().any(|q| {
            matches!(
                q.status,
                OutboundSendStatus::Failed | OutboundSendStatus::SentNeedsAppend
            )
        });
        for q in queued.iter().take(3) {
            let err_tail = q
                .last_error
                .as_deref()
                .map(|e| format!(" · {e}"))
                .unwrap_or_default();
            drawer = drawer.child(
                div()
                    .text_size(p.sp(10.5))
                    .text_color(if q.status == OutboundSendStatus::Failed {
                        p.status_danger
                    } else {
                        p.text_tertiary
                    })
                    .child(if lang.is_zh() {
                        format!(
                            "[外发 · {}] {} -> {} ({}){err_tail}",
                            mail_core::presentation::outbound_status_label(lang, q.status),
                            q.subject,
                            q.recipients_json,
                            q.smtp_message_id
                        )
                    } else {
                        format!(
                            "[Outbound {}] {} -> {} ({}){err_tail}",
                            mail_core::presentation::outbound_status_label(lang, q.status),
                            q.subject,
                            q.recipients_json,
                            q.smtp_message_id
                        )
                    }),
            );
        }
        if !self.whitelist_rules.is_empty() {
            drawer = drawer.child(
                div()
                    .pt(p.sp(4.0))
                    .text_size(p.sp(11.0))
                    .text_color(p.text_primary)
                    .child(tr(
                        lang,
                        "Composite Remote-Content Whitelist (Sender + Origin):",
                        "复合远程内容白名单（发件人 + 资源来源）：",
                    )),
            );
            for (idx, rule) in self.whitelist_rules.iter().enumerate() {
                let rule_id = rule.id.clone();
                let cdn_tag = if rule.is_shared_cdn {
                    tr(lang, " [Shared CDN]", " [共享 CDN]")
                } else {
                    ""
                };
                drawer = drawer.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(p.sp(10.5))
                        .text_color(p.text_secondary)
                        .child(format!(
                            "{} + {}{cdn_tag}",
                            rule.sender_key, rule.resource_origin
                        ))
                        .child(
                            div()
                                .id(("btn-revoke-rcw", idx))
                                .px(p.sp(6.0))
                                .py(p.sp(1.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .text_color(p.status_danger)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let _ = this.vault.remove_remote_whitelist(&rule_id);
                                    this.whitelist_rules =
                                        this.vault.list_remote_whitelist().unwrap_or_default();
                                    cx.notify();
                                }))
                                .child(tr(lang, "Revoke", "撤销")),
                        ),
                );
            }
        }
        drawer = drawer.child(
            div()
                .pt(p.sp(4.0))
                .flex()
                .justify_between()
                .items_center()
                .child(
                    div().when(has_retryable_outbound, |d| {
                        d.child(
                            div()
                                .id("btn-retry-outbound")
                                .px(p.sp(8.0))
                                .py(p.sp(3.0))
                                .rounded(p.r_sm)
                                .bg(p.subtle_fill)
                                .border_1()
                                .border_color(p.status_warning)
                                .text_size(p.sp(11.0))
                                .text_color(p.status_warning)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.retry_pending_outbound_async(cx);
                                }))
                                .child(tr(lang, "Retry Pending Sends", "重试待发送邮件")),
                        )
                    }),
                )
                .child(
                    div()
                        .id("btn-open-sc-ledger")
                        .px(p.sp(8.0))
                        .py(p.sp(3.0))
                        .rounded(p.r_sm)
                        .bg(p.accent_subtle)
                        .text_size(p.sp(11.0))
                        .text_color(p.accent)
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.show_ledger_popover = false;
                            this.refresh_outbound_ledger();
                            this.security_center.active_tab = SecurityCenterTab::Ledger;
                            this.active_tab = ActiveTab::SecurityCenter;
                            cx.notify();
                        }))
                        .child(if lang.is_zh() {
                            format!("安全中心 › 查看全部（共 {} 条）->", self.ledger_total_count)
                        } else {
                            format!("Security Center › View All ({}) ->", self.ledger_total_count)
                        }),
                ),
        );
        drawer
    }

    pub(crate) fn render_raw_source_modal(
        &self,
        p: &TmailPalette,
        subject: &str,
        raw_text: &str,
        truncated: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        let copy_buf = raw_text.to_owned();
        div()
            .id("raw-source-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.36))
            .p(p.sp(24.0))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.raw_source_modal = None;
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("raw-source-card")
                    .occlude()
                    .w(p.sp(760.0))
                    .max_w_full()
                    .h(p.sp(520.0))
                    .max_h_full()
                    .p(p.sp(14.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .flex_col()
                    .gap(p.sp(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_size(p.sp(13.5))
                                            .text_color(p.text_primary)
                                            .child(format!(
                                                "{}: {subject}",
                                                tr(lang, "Raw RFC 5322 Source", "RFC 5322 原始源码")
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_secondary)
                                            .child(if truncated {
                                                tr(
                                                    lang,
                                                    "Read-only plain view (truncated to 96 KiB for UI responsiveness)",
                                                    "只读纯文本视图（为保障界面流畅已截断至 96 KiB）",
                                                )
                                            } else {
                                                tr(
                                                    lang,
                                                    "Read-only decrypted EML view (zero HTML/script execution)",
                                                    "只读解密 EML 视图（不执行任何 HTML 或脚本）",
                                                )
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(p.sp(6.0))
                                    .child(
                                        div()
                                            .id("btn-copy-raw-source")
                                            .px(p.sp(8.0))
                                            .py(p.sp(4.0))
                                            .rounded(p.r_md)
                                            .bg(p.subtle_fill)
                                            .text_size(p.sp(11.5))
                                            .text_color(p.accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    copy_buf.clone(),
                                                ));
                                                this.status_note = tr(
                                                    this.settings.language,
                                                    "Copied raw RFC 5322 source to clipboard.",
                                                    "已复制 RFC 5322 原始源码到剪贴板。",
                                                )
                                                .to_owned();
                                                cx.notify();
                                            }))
                                            .child(tr(lang, "Copy Source", "复制源码")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-close-raw-source")
                                            .px(p.sp(8.0))
                                            .py(p.sp(4.0))
                                            .rounded(p.r_md)
                                            .bg(p.accent)
                                            .text_size(p.sp(11.5))
                                            .text_color(p.text_on_accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.raw_source_modal = None;
                                                cx.notify();
                                            }))
                                            .child(tr(lang, "Close", "关闭")),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("raw-source-scroll")
                            .overflow_y_scroll()
                            .flex_1()
                            .min_h_0()
                            .p(p.sp(10.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_primary)
                            .child(raw_text.to_owned()),
                    ),
            )
    }

    pub(crate) fn render_save_attachment_confirm_modal(
        &self,
        p: &TmailPalette,
        req: &PendingSaveConfirmation,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        let (warn_bg, warn_fg, warn_border) = p.badge_colors(BadgeTone::Warning);
        let modal_title = match req.action_kind {
            PendingAttachmentActionKind::SaveAs => tr(
                lang,
                "Confirm Saving Unverified Attachment",
                "确认保存未验证附件",
            ),
            PendingAttachmentActionKind::ImportIcs => tr(
                lang,
                "Confirm Importing Unverified Calendar (.ics)",
                "确认导入未验证日历附件 (.ics)",
            ),
            PendingAttachmentActionKind::ImportVcf => tr(
                lang,
                "Confirm Importing Unverified Contact (.vcf)",
                "确认导入未验证联系人附件 (.vcf)",
            ),
        };
        let proceed_label = match req.action_kind {
            PendingAttachmentActionKind::SaveAs => {
                tr(lang, "Proceed to Save As…", "继续另存为…")
            }
            PendingAttachmentActionKind::ImportIcs => {
                tr(lang, "Proceed to Import Calendar", "继续导入日历")
            }
            PendingAttachmentActionKind::ImportVcf => {
                tr(lang, "Proceed to Import Contact", "继续导入联系人")
            }
        };
        let warning_body = if req.is_scanning {
            if lang.is_zh() {
                format!(
                    "“{}”正在后台杀毒扫描中，尚未完成验证。建议等待扫描结束后再操作；仅在完全信任发件人时继续。",
                    req.filename
                )
            } else {
                format!(
                    "`{}` is currently being scanned in the background and is not verified yet. Wait for scan completion, or proceed only if you fully trust the sender.",
                    req.filename
                )
            }
        } else if lang.is_zh() {
            format!(
                "“{}”的扫描状态为「{}」（未经本地杀毒引擎验证）。建议先执行扫描，仅在信任发件人时继续。",
                req.filename,
                mail_core::presentation::scan_state_label(lang, req.scan_state)
            )
        } else {
            format!(
                "`{}` scan status is `{}` (not engine verified). Scanning first is recommended; proceed only if you trust the sender.",
                req.filename,
                mail_core::presentation::scan_state_label(lang, req.scan_state)
            )
        };
        let can_scan_first =
            !req.is_scanning && !self.scanning_attachments.contains(&req.attachment_id);
        let att_id_scan_first = req.attachment_id.clone();
        div()
            .id("att-save-confirm-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.36))
            .p(p.sp(24.0))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.pending_save_confirm = None;
                this.status_note = tr(
                    this.settings.language,
                    "Cancelled unverified attachment action.",
                    "已取消未验证附件操作。",
                )
                .to_owned();
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("att-save-confirm-modal")
                    .occlude()
                    .w(p.sp(500.0))
                    .max_w_full()
                    .p(p.sp(16.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(warn_border)
                    .flex()
                    .flex_col()
                    .gap(p.sp(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .text_size(p.sp(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child(modal_title),
                    )
                    .child(
                        div()
                            .px(p.sp(10.0))
                            .py(p.sp(8.0))
                            .rounded(p.r_md)
                            .bg(warn_bg)
                            .text_size(p.sp(11.5))
                            .text_color(warn_fg)
                            .child(warning_body),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(p.sp(6.0))
                            .when(can_scan_first, |d| {
                                d.child(
                                    div()
                                        .id("btn-save-att-scan-first")
                                        .px(p.sp(10.0))
                                        .py(p.sp(5.0))
                                        .rounded(p.r_md)
                                        .bg(p.selected)
                                        .border_1()
                                        .border_color(p.accent)
                                        .text_size(p.sp(11.5))
                                        .text_color(p.accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.pending_save_confirm = None;
                                            this.start_attachment_scan_async(
                                                att_id_scan_first.clone(),
                                                cx,
                                            );
                                        }))
                                        .child(tr(lang, "Scan First", "先去扫描")),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-save-att-confirm-yes")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(warn_border)
                                    .text_size(p.sp(11.5))
                                    .text_color(warn_fg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(pending) = this.pending_save_confirm.take() {
                                            match pending.action_kind {
                                                PendingAttachmentActionKind::SaveAs => {
                                                    this.prompt_save_bytes(
                                                        pending.filename,
                                                        pending.bytes,
                                                        tr(
                                                            this.settings.language,
                                                            "attachment",
                                                            "附件",
                                                        ),
                                                        cx,
                                                    );
                                                }
                                                PendingAttachmentActionKind::ImportIcs => {
                                                    this.execute_import_ics_attachment_now(
                                                        &pending.message_id,
                                                        &pending.part_id,
                                                        cx,
                                                    );
                                                }
                                                PendingAttachmentActionKind::ImportVcf => {
                                                    this.execute_import_vcf_attachment_now(
                                                        &pending.message_id,
                                                        &pending.part_id,
                                                        cx,
                                                    );
                                                }
                                            }
                                        }
                                        cx.notify();
                                    }))
                                    .child(proceed_label),
                            )
                            .child(
                                div()
                                    .id("btn-save-att-confirm-cancel")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_md)
                                    .bg(p.accent)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.pending_save_confirm = None;
                                        this.status_note = tr(
                                            this.settings.language,
                                            "Cancelled unverified attachment action.",
                                            "已取消未验证附件操作。",
                                        )
                                        .to_owned();
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Cancel (Keep Safe)", "取消（保持安全）")),
                            ),
                    ),
            )
    }

    pub(crate) fn render_open_check_modal(
        &self,
        p: &TmailPalette,
        modal: &AttachmentOpenCheckModalState,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        let (tone_bg, tone_fg, tone_border) = p.badge_colors(modal.decision_tone);
        let decision_title = if lang.is_zh() {
            modal.decision_title_zh.clone()
        } else {
            modal.decision_title_en.clone()
        };
        let decision_detail = if lang.is_zh() {
            modal.decision_detail_zh.clone()
        } else {
            modal.decision_detail_en.clone()
        };
        let scan_label = if modal.is_scanning {
            tr(lang, "Scanning in background…", "后台扫描中…").to_owned()
        } else {
            mail_core::presentation::scan_state_label(lang, modal.scan_state).to_owned()
        };
        let att_id_scan = modal.attachment_id.clone();
        let msg_id_save = modal.message_id.clone();
        let part_id_save = modal.part_id.clone();
        let can_scan = modal.can_scan && !self.scanning_attachments.contains(&modal.attachment_id);
        let size_label = if modal.size_bytes >= 1024 * 1024 {
            format!("{:.1} MiB", modal.size_bytes as f64 / (1024.0 * 1024.0))
        } else if modal.size_bytes >= 1024 {
            format!("{} KiB", modal.size_bytes / 1024)
        } else {
            format!("{} B", modal.size_bytes)
        };

        div()
            .id("att-open-check-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.36))
            .p(p.sp(24.0))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.open_check_modal = None;
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("att-open-check-modal")
                    .occlude()
                    .w(p.sp(520.0))
                    .max_w_full()
                    .p(p.sp(16.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(tone_border)
                    .flex()
                    .flex_col()
                    .gap(p.sp(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(p.sp(14.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.text_primary)
                                    .child(tr(
                                        lang,
                                        "Attachment Open Security Check",
                                        "附件打开安全校验",
                                    )),
                            )
                            .child(
                                div()
                                    .px(p.sp(8.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_sm)
                                    .bg(tone_bg)
                                    .border_1()
                                    .border_color(tone_border)
                                    .text_size(p.sp(11.0))
                                    .text_color(tone_fg)
                                    .child(decision_title),
                            ),
                    )
                    .child(
                        div()
                            .px(p.sp(10.0))
                            .py(p.sp(8.0))
                            .rounded(p.r_md)
                            .bg(tone_bg)
                            .border_1()
                            .border_color(tone_border)
                            .text_size(p.sp(11.5))
                            .text_color(tone_fg)
                            .child(decision_detail),
                    )
                    .child(
                        div()
                            .p(p.sp(10.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .flex()
                            .flex_col()
                            .gap(p.sp(4.0))
                            .text_size(p.sp(11.5))
                            .text_color(p.text_secondary)
                            .child(format!(
                                "{}: {} ({}, {})",
                                tr(lang, "File", "文件"),
                                modal.filename,
                                modal.mime_type,
                                size_label
                            ))
                            .child(format!(
                                "{}: {}",
                                tr(lang, "AV Scan Status", "杀毒状态"),
                                scan_label
                            ))
                            .when_some(modal.scan_engine.clone(), |d, eng| {
                                d.child(format!(
                                    "{}: {eng}",
                                    tr(lang, "AV Engine", "杀毒引擎")
                                ))
                            })
                            .when_some(modal.scan_detail.clone(), |d, detail| {
                                d.child(format!(
                                    "{}: {detail}",
                                    tr(lang, "Engine Detail", "引擎详情")
                                ))
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(p.sp(6.0))
                            .when(can_scan, |d| {
                                d.child(
                                    div()
                                        .id("btn-open-check-scan-now")
                                        .px(p.sp(10.0))
                                        .py(p.sp(5.0))
                                        .rounded(p.r_md)
                                        .bg(p.selected)
                                        .border_1()
                                        .border_color(p.accent)
                                        .text_size(p.sp(11.5))
                                        .text_color(p.accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.start_attachment_scan_async(
                                                att_id_scan.clone(),
                                                cx,
                                            );
                                        }))
                                        .child(tr(lang, "Scan Now", "立即扫描")),
                                )
                            })
                            .when(modal.can_save, |d| {
                                d.child(
                                    div()
                                        .id("btn-open-check-save-as")
                                        .px(p.sp(10.0))
                                        .py(p.sp(5.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(p.sp(11.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.open_check_modal = None;
                                            this.save_attachment_via_dialog(
                                                &msg_id_save,
                                                &part_id_save,
                                                cx,
                                            );
                                        }))
                                        .child(tr(lang, "Save As…", "另存为…")),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-open-check-close")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_md)
                                    .bg(p.accent)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.open_check_modal = None;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Close", "关闭")),
                            ),
                    ),
            )
    }

    pub(crate) fn render_link_confirm_modal(
        &self,
        p: &TmailPalette,
        target: &LinkHitTarget,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        let insp = inspect_outbound_link(&target.href, &target.display_text);
        let copy_url = insp
            .safe_open_url
            .clone()
            .unwrap_or_else(|| target.href.clone());
        let (tone_bg, tone_fg, tone_border) = p.badge_colors(if !insp.allowed {
            BadgeTone::Danger
        } else if insp.had_userinfo_spoof || insp.text_host_mismatch || insp.is_punycode {
            BadgeTone::Warning
        } else {
            BadgeTone::Info
        });
        div()
            .id("link-confirm-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.36))
            .p(p.sp(24.0))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.confirm_link_target = None;
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("link-confirm-card")
                    .occlude()
                    .w(p.sp(500.0))
                    .max_w_full()
                    .p(p.sp(16.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(tone_border)
                    .flex()
                    .flex_col()
                    .gap(p.sp(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .text_size(p.sp(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child(tr(
                                lang,
                                "External Link Security Confirmation (Main-Process Guard)",
                                "外部链接安全确认（主进程防护）",
                            )),
                    )
                    .child(
                        div()
                            .px(p.sp(10.0))
                            .py(p.sp(8.0))
                            .rounded(p.r_md)
                            .bg(tone_bg)
                            .text_size(p.sp(11.5))
                            .text_color(tone_fg)
                            .child(format!(
                                "{}: {} · {}: {} · {}",
                                tr(lang, "Scheme", "协议"),
                                insp.scheme,
                                tr(lang, "Host", "主机"),
                                insp.host_display,
                                insp.safe_display_url
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .id("btn-copy-link-confirm")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_url.clone(),
                                        ));
                                        this.status_note = tr(
                                            this.settings.language,
                                            "Copied sanitized link to clipboard",
                                            "已复制安全过滤后的链接到剪贴板",
                                        )
                                        .to_owned();
                                        this.confirm_link_target = None;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Copy Link", "复制链接")),
                            )
                            .child({
                                let mut actions = div().flex().items_center().gap(p.sp(6.0));
                                if insp.allowed {
                                    if let Some(open_url_safe) = insp.safe_open_url.clone() {
                                        let scheme_label = insp.scheme.clone();
                                        actions = actions.child(
                                            div()
                                                .id("btn-open-link-browser")
                                                .px(p.sp(10.0))
                                                .py(p.sp(5.0))
                                                .rounded(p.r_md)
                                                .bg(p.accent)
                                                .text_size(p.sp(11.5))
                                                .text_color(p.text_on_accent)
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.open_url(&open_url_safe);
                                                    this.status_note = format!(
                                                        "Opened verified {scheme_label} link in browser"
                                                    );
                                                    this.confirm_link_target = None;
                                                    cx.notify();
                                                }))
                                                .child(tr(
                                                    lang,
                                                    "Open in Browser",
                                                    "在浏览器中打开",
                                                )),
                                        );
                                    }
                                }
                                actions.child(
                                    div()
                                        .id("btn-close-link-confirm")
                                        .px(p.sp(10.0))
                                        .py(p.sp(5.0))
                                        .rounded(p.r_md)
                                        .bg(if insp.allowed {
                                            p.subtle_fill
                                        } else {
                                            p.accent
                                        })
                                        .text_size(p.sp(11.5))
                                        .text_color(if insp.allowed {
                                            p.text_primary
                                        } else {
                                            p.text_on_accent
                                        })
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.confirm_link_target = None;
                                            cx.notify();
                                        }))
                                        .child(if insp.allowed {
                                            tr(lang, "Dismiss (Keep Safe)", "忽略（保持安全）")
                                        } else {
                                            tr(lang, "Blocked · Close", "已拦截 · 关闭")
                                        }),
                                )
                            }),
                    ),
            )
    }

    pub(crate) fn render_undo_action_toast(
        &self,
        p: &TmailPalette,
        toast: (String, String, String, u64),
        cx: &mut Context<Self>,
    ) -> Div {
        let lang = self.settings.language;
        let (msg_id, prev_folder, label, _gen) = toast;
        div()
            .absolute()
            .occlude()
            .left(p.sp(68.0))
            .bottom(p.sp(16.0))
            .w(p.sp(340.0))
            .px(p.sp(12.0))
            .py(p.sp(10.0))
            .rounded(p.r_lg)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .items_center()
            .justify_between()
            .gap(p.sp(8.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex_1()
                    .text_size(p.sp(12.0))
                    .text_color(p.text_primary)
                    .child(label),
            )
            .child(
                div()
                    .id("btn-undo-folder-action")
                    .px(p.sp(10.0))
                    .py(p.sp(4.0))
                    .rounded(p.r_md)
                    .bg(p.accent)
                    .text_size(p.sp(11.5))
                    .text_color(p.text_on_accent)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this
                            .vault
                            .undo_move_message_folder(&msg_id, &prev_folder)
                            .is_ok()
                        {
                            this.status_note = format!("Restored message back to `{prev_folder}`");
                            this.reload_messages_from_vault(cx);
                        }
                        this.undo_action_toast = None;
                        cx.notify();
                    }))
                    .child(tr(lang, "Undo", "撤销")),
            )
    }

    pub(crate) fn render_command_palette_overlay(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let items = build_filtered_palette_items(
            &self.command_palette.query,
            self.settings.shortcut_scheme,
            self.settings.language,
            &self.folders,
            &self.accounts,
            &self.messages,
        );
        render_command_palette(
            &self.command_palette,
            self.settings.language,
            &self.cmd_palette_input,
            &items,
            p,
            |this, cx| {
                this.command_palette.open = false;
                this.command_palette.query.clear();
                cx.notify();
            },
            |this, kind, cx| this.execute_palette_command_no_win(kind, cx),
            cx,
        )
    }

    pub(crate) fn render_undo_send_toast(
        &self,
        p: &TmailPalette,
        out_toast: (String, String),
        cx: &mut Context<Self>,
    ) -> Div {
        let lang = self.settings.language;
        let (out_id, subj) = out_toast;
        let (_, priv_fg, _) = p.badge_colors(BadgeTone::Privacy);
        div()
            .absolute()
            .occlude()
            .right(p.sp(16.0))
            .bottom(p.sp(16.0))
            .w(p.sp(360.0))
            .px(p.sp(12.0))
            .py(p.sp(10.0))
            .rounded(p.r_lg)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .items_center()
            .justify_between()
            .gap(p.sp(8.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .text_color(p.text_primary)
                            .child(format!(
                                "{}: {subj}",
                                tr(lang, "Sent (Undo window)", "已发送（可撤销窗口）")
                            )),
                    )
                    .child(
                        div()
                            .text_size(p.sp(10.5))
                            .text_color(priv_fg)
                            .child(tr(
                                lang,
                                "UTC Date · Anon Msg-ID · No X-Mailer · EXIF Stripped",
                                "UTC 时间 · 匿名 Msg-ID · 隐藏 X-Mailer · 已剥离 EXIF",
                            )),
                    ),
            )
            .child(
                div()
                    .id("btn-undo-send")
                    .px(p.sp(10.0))
                    .py(p.sp(5.0))
                    .rounded(p.r_md)
                    .bg(p.accent)
                    .text_size(p.sp(11.5))
                    .text_color(p.text_on_accent)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.vault.cancel_outbound_if_delayed(&out_id).unwrap_or(false) {
                            this.status_note =
                                format!("Cancelled outbound {out_id} before SMTP dispatch");
                        }
                        this.pending_undo_outbound = None;
                        cx.notify();
                    }))
                    .child(tr(lang, "Undo", "撤销")),
            )
    }

    pub(crate) fn render_about_modal(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        let version_line = format!("Tmail v{CURRENT_APP_VERSION} (seq {CURRENT_RELEASE_SEQ})");
        let copy_info = format!(
            "{version_line}\nVault: {}\nSandbox: {:?}\nLicense: MITNC-1.0 (LicenseRef-MITNC-1.0)\nRepository: https://github.com/madlaxcb/Tmail",
            self.vault.posture.mode_label, self.sandbox_caps.status
        );
        let (ok_bg, ok_fg, ok_bdr) = p.badge_colors(BadgeTone::Success);
        let (info_bg, info_fg, info_bdr) = p.badge_colors(BadgeTone::Info);
        let (_, warn_fg, _) = p.badge_colors(BadgeTone::Warning);
        let sandbox_icon_color = if self.sandbox_caps.status == SandboxStatus::Enforced {
            ok_fg
        } else {
            warn_fg
        };

        div()
            .id("about-modal-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.36))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.show_about_modal = false;
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("about-modal-card")
                    .occlude()
                    .w(p.sp(460.0))
                    .max_w_full()
                    .p(p.sp(22.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_strong)
                    .flex()
                    .flex_col()
                    .gap(p.sp(14.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .on_mouse_down(MouseButton::Right, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .on_click(cx.listener(|_, _, _, cx| {
                        cx.stop_propagation();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(12.0))
                            .child(
                                div()
                                    .size(p.sp(48.0))
                                    .flex_shrink_0()
                                    .rounded(p.r_lg)
                                    .bg(p.accent_subtle)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(lucide_icon(ICON_MAIL, p.sp(24.0), p.accent)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(p.sp(2.0))
                                    .child(
                                        div()
                                            .text_size(p.sp(18.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(p.text_primary)
                                            .child("Tmail"),
                                    )
                                    .child(
                                        div()
                                            .text_size(p.sp(12.0))
                                            .text_color(p.accent)
                                            .child(version_line),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .text_size(p.sp(12.5))
                            .text_color(p.text_secondary)
                            .child(tr(
                                lang,
                                "Privacy-first encrypted desktop email client built with Rust, GPUI, SQLCipher 4, and OS-sandboxed HTML rendering.",
                                "基于 Rust、GPUI、SQLCipher 4 与操作系统沙箱渲染构建的隐私优先加密桌面邮件客户端。",
                            )),
                    )
                    .child(
                        div()
                            .p(p.sp(12.0))
                            .rounded(p.r_lg)
                            .bg(p.subtle_fill)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .flex_col()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(8.0))
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_primary)
                                    .child(lucide_icon(ICON_LOCK, p.sp(14.0), info_fg))
                                    .child(mail_core::presentation::localized_vault_mode_label(
                                        lang,
                                        &self.vault.posture.mode_label,
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(8.0))
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_primary)
                                    .child(lucide_icon(
                                        ICON_SHIELD_CHECK,
                                        p.sp(14.0),
                                        sandbox_icon_color,
                                    ))
                                    .child(format!(
                                        "{}: {}",
                                        tr(lang, "Render Sandbox", "渲染沙箱"),
                                        sandbox_status_label(lang, self.sandbox_caps.status),
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_secondary)
                                    .child(tr(
                                        lang,
                                        "Zero telemetry · Remote images blocked by default · Offline local PIM",
                                        "零遥测 · 默认拦截远程图片 · 离线本地日历/任务/联系人",
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap(p.sp(6.0))
                                    .pt(p.sp(2.0))
                                    .child(
                                        div()
                                            .px(p.sp(7.0))
                                            .py(p.sp(2.0))
                                            .rounded(p.r_pill)
                                            .bg(ok_bg)
                                            .border_1()
                                            .border_color(ok_bdr)
                                            .text_size(p.sp(10.5))
                                            .text_color(ok_fg)
                                            .child("MITNC-1.0"),
                                    )
                                    .child(
                                        div()
                                            .px(p.sp(7.0))
                                            .py(p.sp(2.0))
                                            .rounded(p.r_pill)
                                            .bg(info_bg)
                                            .border_1()
                                            .border_color(info_bdr)
                                            .text_size(p.sp(10.5))
                                            .text_color(info_fg)
                                            .child("SQLCipher 4 + Ed25519"),
                                    ),
                            )
                            .child(
                                div()
                                    .pt(p.sp(2.0))
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_tertiary)
                                    .child("Copyright (c) 2026 madlaxcb · github.com/madlaxcb/Tmail"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .id("btn-about-copy")
                                    .h(p.sp(30.0))
                                    .px(p.sp(12.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(p.border_subtle)
                                    .flex()
                                    .items_center()
                                    .text_size(p.sp(12.0))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_info.clone(),
                                        ));
                                        this.status_note = tr(
                                            this.settings.language,
                                            "Copied version info to clipboard.",
                                            "已复制版本信息到剪贴板。",
                                        )
                                        .to_owned();
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Copy Version Info", "复制版本信息")),
                            )
                            .child(
                                div()
                                    .id("btn-about-close")
                                    .h(p.sp(30.0))
                                    .px(p.sp(14.0))
                                    .rounded(p.r_md)
                                    .bg(p.accent)
                                    .flex()
                                    .items_center()
                                    .text_size(p.sp(12.0))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.show_about_modal = false;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Close", "关闭")),
                            ),
                    ),
            )
    }
}
