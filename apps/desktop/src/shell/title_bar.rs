use super::{ActiveTab, TmailShell};
use crate::icons::{ICON_CHEVRON_DOWN, ICON_MAIL, ICON_PEN_LINE, ICON_SETTINGS, ICON_X, lucide_icon};
use crate::theme::TmailPalette;
use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder as _,
};
use gpui_component::TitleBar;
use mail_core::domain::ReadingPaneLayout;
use mail_core::presentation::{BadgeTone, tr};
use mail_core::presentation::tokens::LAYOUT;
use mail_core::SandboxStatus;

/// Prevents `gpui-component`'s `TitleBar` drag handler from turning button clicks
/// into `window.start_window_move()` on Windows/Linux.
fn title_bar_interactive<E: StatefulInteractiveElement>(el: E) -> E {
    el.on_mouse_down(MouseButton::Left, |_, window, cx| {
        window.prevent_default();
        cx.stop_propagation();
    })
}

impl TmailShell {
    pub(crate) fn render_title_bar(&self, p: &TmailPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let lang = self.settings.language;
        let tab_btn = |id: &'static str, icon_path: &'static str, label: &'static str, tab: ActiveTab| {
            let active = self.active_tab == tab;
            let fg = if active { p.accent } else { p.text_secondary };
            title_bar_interactive(
                div()
                    .id(id)
                    .px(p.sp(10.0))
                    .py(p.sp(4.0))
                    .rounded(p.r_md)
                    .bg(if active { p.selected } else { p.subtle_fill })
                    .border_1()
                    .border_color(if active { p.accent } else { p.border_subtle })
                    .flex()
                    .items_center()
                    .gap(p.sp(5.0))
                    .text_size(p.sp(12.0))
                    .text_color(fg)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.active_tab = tab;
                        this.schedule_idle_reclaim(cx);
                        cx.notify();
                    }))
                    .child(lucide_icon(icon_path, p.sp(13.0), fg))
                    .child(label),
            )
        };

        let sandbox_tone = if self.sandbox_caps.status == SandboxStatus::Enforced {
            BadgeTone::Success
        } else {
            BadgeTone::Warning
        };
        let (sb_bg, sb_fg, sb_border) = p.badge_colors(sandbox_tone);
        let has_egress = !self.ledger_entries.is_empty();
        let (eg_bg, eg_fg, eg_border) = p.badge_colors(if has_egress {
            BadgeTone::Privacy
        } else {
            BadgeTone::Neutral
        });
        let (vt_bg, vt_fg, vt_border) = p.badge_colors(BadgeTone::Info);

        let bar_body = div()
            .flex_1()
            .min_w_0()
            .flex()
            .items_center()
            .justify_between()
            .px(p.sp(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .min_w_0()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(p.sp(5.0))
                                    .text_size(p.sp(13.0))
                                    .text_color(p.text_primary)
                                    .child(lucide_icon(ICON_MAIL, p.sp(15.0), p.accent))
                                    .child("Tmail"),
                            )
                            .child({
                                let active_acct = self.active_account_id.as_deref().and_then(|id| {
                                    self.accounts.iter().find(|a| a.id == id)
                                });
                                let acct_title = active_acct
                                    .map(|a| a.label.clone())
                                    .unwrap_or_else(|| tr(lang, "All Accounts", "所有账户").to_owned());
                                let swatch = active_acct
                                    .map(|a| p.account_color(usize::from(a.color_index)))
                                    .unwrap_or(p.accent);
                                title_bar_interactive(
                                    div()
                                        .id("btn-account-switcher")
                                        .px(p.sp(8.0))
                                        .py(p.sp(4.0))
                                        .rounded(p.r_md)
                                        .bg(if self.show_account_switcher {
                                            p.selected
                                        } else {
                                            p.subtle_fill
                                        })
                                        .border_1()
                                        .border_color(if self.show_account_switcher {
                                            p.accent
                                        } else {
                                            p.border_subtle
                                        })
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(5.0))
                                        .text_size(p.sp(11.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.show_account_switcher = !this.show_account_switcher;
                                            cx.notify();
                                        }))
                                        .child(div().size(p.sp(7.0)).rounded(p.r_pill).bg(swatch))
                                        .child(acct_title)
                                        .child(lucide_icon(
                                            ICON_CHEVRON_DOWN,
                                            p.sp(12.0),
                                            p.text_tertiary,
                                        )),
                                )
                            })
                            .child(tab_btn("tab-inbox", ICON_MAIL, tr(lang, "Mailbox", "邮箱"), ActiveTab::Inbox))
                            .child(
                                title_bar_interactive(
                                    div()
                                        .id("tab-compose")
                                        .px(p.sp(10.0))
                                        .py(p.sp(4.0))
                                        .rounded(p.r_md)
                                        .bg(if self.active_tab == ActiveTab::Composer {
                                            p.selected
                                        } else {
                                            p.accent_subtle
                                        })
                                        .border_1()
                                        .border_color(if self.active_tab == ActiveTab::Composer {
                                            p.accent
                                        } else {
                                            p.border_subtle
                                        })
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(5.0))
                                        .text_size(p.sp(12.0))
                                        .text_color(p.accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            if this.settings.compose_in_tab && this.composer.is_some() {
                                                this.active_tab = ActiveTab::Composer;
                                                cx.notify();
                                            } else {
                                                this.open_new_composer(window, cx);
                                            }
                                        }))
                                        .child(lucide_icon(ICON_PEN_LINE, p.sp(13.0), p.accent))
                                        .child(if self.composer.is_some() {
                                            tr(lang, "Composer", "写信")
                                        } else if !self.settings.compose_in_tab {
                                            tr(lang, "+ Compose Window", "+ 新建写信窗口")
                                        } else {
                                            tr(lang, "+ Compose", "+ 写信")
                                        }),
                                ),
                            )
                            .children(self.open_message_tabs.iter().enumerate().map(|(tidx, tab)| {
                                let is_cur = self.active_tab == ActiveTab::Inbox
                                    && self.selected_msg_id == tab.message_id;
                                let mid_select = tab.message_id.clone();
                                let mid_mid_close = tab.message_id.clone();
                                let mid_x_close = tab.message_id.clone();
                                let fg = if is_cur { p.accent } else { p.text_primary };
                                title_bar_interactive(
                                    div()
                                        .id(("msg-tab", tidx))
                                        .max_w(p.sp(170.0))
                                        .pl(p.sp(8.0))
                                        .pr(p.sp(5.0))
                                        .py(p.sp(4.0))
                                        .rounded(p.r_md)
                                        .bg(if is_cur { p.selected } else { p.subtle_fill })
                                        .border_1()
                                        .border_color(if is_cur { p.accent } else { p.border_subtle })
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(5.0))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.select_message_by_id(&mid_select, cx);
                                        }))
                                        .on_mouse_down(
                                            MouseButton::Middle,
                                            cx.listener(move |this, _, _, cx| {
                                                this.close_message_tab(&mid_mid_close, cx);
                                                cx.stop_propagation();
                                            }),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_size(p.sp(11.5))
                                                .text_color(fg)
                                                .child(SharedString::from(tab.title.clone())),
                                        )
                                        .child(
                                            title_bar_interactive(
                                                div()
                                                    .id(("msg-tab-close", tidx))
                                                    .p(p.sp(2.0))
                                                    .rounded(p.r_sm)
                                                    .hover(|s| s.bg(p.hover_fill))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.close_message_tab(&mid_x_close, cx);
                                                        cx.stop_propagation();
                                                    }))
                                                    .child(lucide_icon(
                                                        ICON_X,
                                                        p.sp(11.0),
                                                        p.text_tertiary,
                                                    )),
                                            ),
                                        ),
                                )
                            }))
                            .child(tab_btn("tab-settings", ICON_SETTINGS, tr(lang, "Settings", "设置"), ActiveTab::Settings)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(p.sp(6.0))
                            .child(
                                title_bar_interactive(
                                    div()
                                        .id("btn-command-palette")
                                        .px(p.sp(8.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_secondary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.toggle_command_palette(window, cx);
                                        }))
                                        .child("Ctrl+K"),
                                ),
                            )
                            .when(self.active_tab == ActiveTab::Inbox, |d| {
                                d.child(
                                    title_bar_interactive(
                                        div()
                                            .id("btn-cycle-reading-pane")
                                            .px(p.sp(8.0))
                                            .py(p.sp(3.0))
                                            .rounded(p.r_md)
                                            .bg(p.subtle_fill)
                                            .border_1()
                                            .border_color(p.border_subtle)
                                            .text_size(p.sp(11.0))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.cycle_reading_pane_layout(cx);
                                            }))
                                            .child(match self.settings.reading_pane_layout {
                                                ReadingPaneLayout::Right => tr(lang, "Pane: Right", "窗格: 右侧"),
                                                ReadingPaneLayout::Bottom => tr(lang, "Pane: Bottom", "窗格: 底部"),
                                                ReadingPaneLayout::Off => tr(lang, "Pane: Off", "窗格: 关闭"),
                                            }),
                                    ),
                                )
                            })
                            .when(self.settings.ui_zoom_percent != 100, |d| {
                                d.child(
                                    title_bar_interactive(
                                        div()
                                            .id("btn-title-ui-zoom-reset")
                                            .px(p.sp(7.0))
                                            .py(p.sp(3.0))
                                            .rounded(p.r_md)
                                            .bg(p.selected)
                                            .text_size(p.sp(11.0))
                                            .text_color(p.accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.set_ui_zoom(100, Some(window), cx);
                                            }))
                                            .child(if lang.is_zh() {
                                                format!("界面 {}%", self.settings.ui_zoom_percent)
                                            } else {
                                                format!("UI {}%", self.settings.ui_zoom_percent)
                                            }),
                                    ),
                                )
                            })
                            .child(
                                div()
                                    .px(p.sp(8.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_pill)
                                    .bg(vt_bg)
                                    .border_1()
                                    .border_color(vt_border)
                                    .text_size(p.sp(11.0))
                                    .text_color(vt_fg)
                                    .child(mail_core::presentation::localized_vault_mode_label(
                                        lang,
                                        &self.vault.posture.mode_label,
                                    )),
                            )
                            .child(
                                title_bar_interactive(
                                    div()
                                        .id("btn-outbound-ledger")
                                        .px(p.sp(8.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_pill)
                                        .bg(eg_bg)
                                        .border_1()
                                        .border_color(eg_border)
                                        .flex()
                                        .items_center()
                                        .gap(p.sp(5.0))
                                        .text_size(p.sp(11.0))
                                        .text_color(eg_fg)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.show_ledger_popover = !this.show_ledger_popover;
                                            if this.show_ledger_popover {
                                                this.ledger_entries = this
                                                    .vault
                                                    .recent_ledger_entries(20)
                                                    .unwrap_or_default();
                                                this.whitelist_rules = this
                                                    .vault
                                                    .list_remote_whitelist()
                                                    .unwrap_or_default();
                                            }
                                            cx.notify();
                                        }))
                                        .child(
                                            div()
                                                .size(p.sp(6.0))
                                                .rounded(p.r_pill)
                                                .bg(if has_egress { eg_fg } else { p.text_tertiary }),
                                        )
                                        .child(if has_egress {
                                            format!("{} {}", tr(lang, "Egress:", "外联:"), self.ledger_entries.len())
                                        } else {
                                            tr(lang, "Egress: 0", "外联: 0").to_owned()
                                        }),
                                ),
                            )
                            .child(
                                div()
                                    .px(p.sp(8.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_pill)
                                    .bg(sb_bg)
                                    .border_1()
                                    .border_color(sb_border)
                                    .text_size(p.sp(11.0))
                                    .text_color(sb_fg)
                                    .child(if self.sandbox_caps.status == SandboxStatus::Enforced {
                                        tr(lang, "Sandbox: Enforced", "沙箱: 强制")
                                    } else {
                                        tr(lang, "Sandbox: Fail-Closed", "沙箱: 降级")
                                    }),
                            )
                            .child(
                                title_bar_interactive(
                                    div()
                                        .id("btn-lang-toggle")
                                        .px(p.sp(8.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.settings.language = this.settings.language.toggle();
                                            this.persist_settings();
                                            this.refresh_localized_placeholders(window, cx);
                                            cx.notify();
                                        }))
                                        .child(lang.toggle().short_label()),
                                ),
                            )
                            .child(
                                title_bar_interactive(
                                    div()
                                        .id("btn-theme-toggle")
                                        .px(p.sp(8.0))
                                        .py(p.sp(3.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.toggle_explicit_theme(Some(window), cx);
                                        }))
                                        .child(if self.is_dark {
                                            tr(lang, "Light", "亮色")
                                        } else {
                                            tr(lang, "Dark", "暗色")
                                        }),
                                ),
                            ),
                    );
        if self.settings.use_system_titlebar {
            div()
                .h(p.sp(f32::from(LAYOUT.titlebar_height)))
                .bg(p.chrome)
                .border_b_1()
                .border_color(p.border_subtle)
                .flex()
                .items_center()
                .child(bar_body)
                .into_any_element()
        } else {
            TitleBar::new()
                .h(p.sp(f32::from(LAYOUT.titlebar_height)))
                .bg(p.chrome)
                .border_b_1()
                .border_color(p.border_subtle)
                .child(bar_body)
                .into_any_element()
        }
    }
}
