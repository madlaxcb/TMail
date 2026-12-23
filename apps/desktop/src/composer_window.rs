//! Standalone `880×680` Composer window (`ui_design_plan_v1.1.md` §5.6) used when
//! `settings.compose_in_tab == false`, sharing `LocalMailVault` and `render_composer_pane`.

use crate::composer::{
    ComposerInputHandles, ComposerState, append_markdown_snippet, read_local_attachment_paths,
    render_composer_pane, save_composer_draft,
};
use crate::shell::TmailShell;
use crate::theme::TmailPalette;
use gpui::{
    App, AppContext, Bounds, Context, FocusHandle, Focusable, InteractiveElement, IntoElement,
    KeyDownEvent, MouseButton, ParentElement, PathPromptOptions, Render, StatefulInteractiveElement,
    Styled, Subscription, WeakEntity, Window, WindowAppearance, WindowBounds, WindowOptions, div,
    px, size,
};
use gpui_component::Root;
use gpui_component::TitleBar;
use gpui_component::input::{InputEvent, InputState, TextareaState};
use mail_app_host::storage_bridge::{LocalMailVault, OutboundProtectionMode};
use mail_core::domain::{AccountRecord, AppSettingsRecord, DraftRecord, PgpKeyRecord, SmimeCertRecord};
use mail_core::presentation::tr;
use mail_protocol::AnonymousOutboundPolicy;
use std::time::Duration;

pub struct ComposerWindowView {
    focus_handle: FocusHandle,
    shell_weak: WeakEntity<TmailShell>,
    vault: LocalMailVault,
    accounts: Vec<AccountRecord>,
    saved_drafts: Vec<DraftRecord>,
    settings: AppSettingsRecord,
    cli_high_contrast: bool,
    system_is_dark: bool,
    composer: ComposerState,
    inputs: ComposerInputHandles,
    pgp_keys: Vec<PgpKeyRecord>,
    smime_certs: Vec<SmimeCertRecord>,
    pending_send: bool,
    pending_discard: bool,
    pending_sync_inputs: bool,
    _subscriptions: Vec<Subscription>,
}

impl ComposerWindowView {
    #[allow(clippy::too_many_arguments)]
    fn new(
        shell_weak: WeakEntity<TmailShell>,
        vault: LocalMailVault,
        initial: ComposerState,
        focus_body: bool,
        settings: AppSettingsRecord,
        cli_high_contrast: bool,
        accounts: Vec<AccountRecord>,
        saved_drafts: Vec<DraftRecord>,
        pgp_keys: Vec<PgpKeyRecord>,
        smime_certs: Vec<SmimeCertRecord>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let to_init = initial.to_input.clone();
        let cc_init = initial.cc_input.clone();
        let bcc_init = initial.bcc_input.clone();
        let subj_init = initial.subject.clone();
        let body_init = initial.body_text.clone();

        let lang = settings.language;
        let to = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                lang,
                "Comma-separated recipient emails...",
                "收件人邮箱（逗号分隔）…",
            ));
            if !to_init.is_empty() {
                s.set_value(to_init, window, cx);
            }
            s
        });
        let cc = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                lang,
                "Optional Cc recipients...",
                "抄送（可选）…",
            ));
            if !cc_init.is_empty() {
                s.set_value(cc_init, window, cx);
            }
            s
        });
        let bcc = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                lang,
                "Bcc recipients (SMTP RCPT only; omitted from MIME headers)...",
                "密送（仅 SMTP 投递，不写入邮件头）…",
            ));
            if !bcc_init.is_empty() {
                s.set_value(bcc_init, window, cx);
            }
            s
        });
        let subject = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(tr(
                lang,
                "Message subject...",
                "邮件主题…",
            ));
            if !subj_init.is_empty() {
                s.set_value(subj_init, window, cx);
            }
            s
        });
        let body = cx.new(|cx| {
            let mut s = TextareaState::new(window, cx)
                .rows(14)
                .placeholder(tr(
                    lang,
                    "Write encrypted message (CJK IME + selection + Markdown)...",
                    "撰写加密邮件（支持中文输入法、选区与 Markdown）…",
                ));
            if !body_init.is_empty() {
                s.set_value(body_init, window, cx);
            }
            s
        });

        let inputs = ComposerInputHandles {
            to: to.clone(),
            cc: cc.clone(),
            bcc: bcc.clone(),
            subject: subject.clone(),
            body: body.clone(),
        };

        let mut subs = Vec::new();
        let system_is_dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        subs.push(cx.observe_window_appearance(window, |this, win, cx| {
            this.system_is_dark = matches!(
                win.appearance(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            );
            cx.notify();
        }));
        for (ix, ent) in [(0usize, to.clone()), (1, cc), (2, bcc), (3, subject)] {
            subs.push(cx.subscribe_in(&ent, window, move |this, st, ev, win, cx| match ev {
                InputEvent::Change => {
                    let val = st.read(cx).value().to_string();
                    match ix {
                        0 => this.composer.to_input = val,
                        1 => this.composer.cc_input = val,
                        2 => this.composer.bcc_input = val,
                        _ => this.composer.subject = val,
                    }
                    this.schedule_autosave(cx);
                    cx.notify();
                }
                InputEvent::PressEnter { secondary: true, .. } => {
                    this.send_and_close(win, cx);
                }
                _ => {}
            }));
        }
        subs.push(cx.subscribe_in(&body, window, |this, st, ev, win, cx| match ev {
            InputEvent::Change => {
                this.composer.body_text = st.read(cx).value().to_string();
                this.schedule_autosave(cx);
                cx.notify();
            }
            InputEvent::PressEnter { secondary: true, .. } => {
                this.send_and_close(win, cx);
            }
            _ => {}
        }));

        if focus_body {
            body.read(cx).focus_handle(cx).focus(window, cx);
        } else {
            to.read(cx).focus_handle(cx).focus(window, cx);
        }

        Self {
            focus_handle: cx.focus_handle(),
            shell_weak,
            vault,
            accounts,
            saved_drafts,
            settings,
            cli_high_contrast,
            system_is_dark,
            composer: initial,
            inputs,
            pgp_keys,
            smime_certs,
            pending_send: false,
            pending_discard: false,
            pending_sync_inputs: false,
            _subscriptions: subs,
        }
    }

    fn save_draft_now(&mut self, cx: &mut Context<Self>) {
        save_composer_draft(
            &self.vault,
            &mut self.composer,
            self.settings.utc_date_enabled,
            self.settings.strip_exif_default,
        );
        self.saved_drafts = self.vault.list_drafts(None).unwrap_or_default();
        cx.notify();
    }

    fn schedule_autosave(&mut self, cx: &mut Context<Self>) {
        self.composer.autosave_gen = self.composer.autosave_gen.saturating_add(1);
        let gen = self.composer.autosave_gen;
        let lang = self.settings.language;
        self.composer.autosave_status = tr(
            lang,
            "Saving encrypted draft (2s debounce)...",
            "正在保存加密草稿（2 秒防抖）...",
        )
        .to_owned();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = this.update(cx, |view, cx| {
                if view.composer.autosave_gen == gen {
                    view.save_draft_now(cx);
                }
            });
        })
        .detach();
    }

    fn attach_files(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(
                tr(
                    self.settings.language,
                    "Attach files to encrypted draft",
                    "选择要添加到加密草稿的附件",
                )
                .into(),
            ),
        });
        let strip_exif = self.settings.strip_exif_default;
        cx.spawn(async move |this, cx| {
            let paths = match rx.await {
                Ok(Ok(Some(paths))) => paths,
                _ => return,
            };
            let (added, errors) = cx
                .background_executor()
                .spawn(async move { read_local_attachment_paths(paths, strip_exif) })
                .await;
            let _ = this.update(cx, |view, cx| {
                let any_added = !added.is_empty();
                view.composer.attachments.extend(added);
                if !errors.is_empty() {
                    view.composer.error_note = Some(errors.join("; "));
                }
                if any_added {
                    view.schedule_autosave(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn send_and_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let to = self.composer.parsed_to();
        let cc = self.composer.parsed_cc();
        let bcc = self.composer.parsed_bcc();
        let lang = self.settings.language;
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            self.composer.error_note = Some(
                tr(
                    lang,
                    "Enter at least one valid To/Cc/Bcc email address before sending.",
                    "请先填写至少一个有效的收件人/抄送/密送邮箱地址。",
                )
                .to_owned(),
            );
            cx.notify();
            return;
        }
        let policy = AnonymousOutboundPolicy {
            utc_date: self.settings.utc_date_enabled,
            strip_x_mailer: self.settings.strip_x_mailer,
            strip_image_exif: self.settings.strip_exif_default,
        };
        let undo_secs = u64::from(self.settings.undo_send_delay_secs);
        let subj = if self.composer.subject.trim().is_empty() {
            tr(lang, "(no subject)", "（无主题）").to_owned()
        } else {
            self.composer.subject.clone()
        };
        match self.vault.send_composed_email(
            self.composer.draft_id.as_deref(),
            &self.composer.account_id,
            &self.composer.from_email,
            &to,
            &cc,
            &bcc,
            &subj,
            self.composer.body_mode,
            &self.composer.body_text,
            self.composer.in_reply_to.as_deref(),
            self.composer.references.as_deref(),
            &self.composer.attachments,
            self.composer.confirm_risky_attachments,
            policy,
            undo_secs,
            self.composer.protection_mode,
        ) {
            Ok(rec) => {
                let shell_weak = self.shell_weak.clone();
                let _ = shell_weak.update(cx, |shell, cx| {
                    shell.schedule_outbound_dispatch(rec, subj, undo_secs, cx);
                });
                window.remove_window();
            }
            Err(err) => {
                self.composer.error_note = Some(err);
                cx.notify();
            }
        }
    }

    fn capture_key_down(
        &mut self,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = ev.keystroke.key.as_str();
        let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
        let shift = ev.keystroke.modifiers.shift;
        if ctrl && !shift && key == "enter" {
            self.send_and_close(window, cx);
            cx.stop_propagation();
        } else if ctrl && !shift && key == "s" {
            self.save_draft_now(cx);
            cx.stop_propagation();
        } else if !ctrl && key == "escape" {
            self.save_draft_now(cx);
            window.remove_window();
            cx.stop_propagation();
        }
    }
}

impl Focusable for ComposerWindowView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for ComposerWindowView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.pending_discard {
            self.pending_discard = false;
            if let Some(did) = self.composer.draft_id.clone() {
                let _ = self.vault.delete_draft(&did);
            }
            window.remove_window();
            return div().into_any_element();
        }
        if self.pending_send {
            self.pending_send = false;
            self.send_and_close(window, cx);
            if self.composer.error_note.is_none() {
                return div().into_any_element();
            }
        }
        if self.pending_sync_inputs {
            self.pending_sync_inputs = false;
            let to = self.composer.to_input.clone();
            let cc = self.composer.cc_input.clone();
            let bcc = self.composer.bcc_input.clone();
            let subj = self.composer.subject.clone();
            let body = self.composer.body_text.clone();
            self.inputs.to.update(cx, |s, cx| s.set_value(to, window, cx));
            self.inputs.cc.update(cx, |s, cx| s.set_value(cc, window, cx));
            self.inputs.bcc.update(cx, |s, cx| s.set_value(bcc, window, cx));
            self.inputs.subject.update(cx, |s, cx| s.set_value(subj, window, cx));
            self.inputs.body.update(cx, |s, cx| s.set_value(body, window, cx));
        }
        let effective_dark = self.settings.effective_dark_mode(self.system_is_dark);
        let p = TmailPalette::from_config_scaled(
            effective_dark,
            self.settings.high_contrast || self.cli_high_contrast,
            f32::from(self.settings.radius_base),
            self.settings.ui_zoom_percent,
        );
        let has_own_key = self
            .pgp_keys
            .iter()
            .any(|k| k.has_private_key && k.account_id == self.composer.account_id);
        let has_own_cert = self
            .smime_certs
            .iter()
            .any(|c| c.has_private_key && c.account_id == self.composer.account_id);
        let lang = self.settings.language;
        let pgp_hint = match self.composer.protection_mode {
            OutboundProtectionMode::None => None,
            OutboundProtectionMode::PgpMime => Some(if has_own_key {
                tr(lang, "PGP/MIME RFC 9788 Active ✓", "PGP/MIME RFC 9788 已启用 ✓")
            } else {
                tr(lang, "Missing Account PGP Key", "缺少此账户的 PGP 密钥")
            }),
            OutboundProtectionMode::Smime => Some(if has_own_cert {
                tr(lang, "S/MIME 4.0 RFC 9788 Active ✓", "S/MIME 4.0 RFC 9788 已启用 ✓")
            } else {
                tr(lang, "Missing Account S/MIME Cert", "缺少此账户的 S/MIME 证书")
            }),
        };
        let comp_el = render_composer_pane(
            &self.composer,
            lang,
            &self.inputs,
            &self.accounts,
            &self.saved_drafts,
            &[],
            self.settings.utc_date_enabled,
            self.settings.strip_x_mailer,
            pgp_hint,
            &p,
            |_this, _email, _window, _cx| {},
            |this, idx, cx| {
                if let Some(acct) = this.accounts.get(idx).cloned() {
                    this.composer.account_id = acct.id;
                    this.composer.from_email = acct.email;
                    this.schedule_autosave(cx);
                    cx.notify();
                }
            },
            |this, cx| {
                this.composer.show_cc_bcc = !this.composer.show_cc_bcc;
                cx.notify();
            },
            |this, mode, cx| {
                this.composer.body_mode = mode;
                this.schedule_autosave(cx);
                cx.notify();
            },
            |this, action, window, cx| {
                let next_body = append_markdown_snippet(&this.composer.body_text, action);
                this.composer.body_text = next_body.clone();
                this.inputs
                    .body
                    .update(cx, |ta, cx| ta.set_value(next_body, window, cx));
                this.schedule_autosave(cx);
                cx.notify();
            },
            |this, cx| {
                this.composer.protection_mode = match this.composer.protection_mode {
                    OutboundProtectionMode::None => OutboundProtectionMode::PgpMime,
                    OutboundProtectionMode::PgpMime => OutboundProtectionMode::Smime,
                    OutboundProtectionMode::Smime => OutboundProtectionMode::None,
                };
                cx.notify();
            },
            |this, idx, cx| {
                if let Some(att) = this.composer.attachments.get_mut(idx) {
                    att.keep_image_metadata = !att.keep_image_metadata;
                }
                this.schedule_autosave(cx);
                cx.notify();
            },
            |this, idx, cx| {
                if idx < this.composer.attachments.len() {
                    this.composer.attachments.remove(idx);
                }
                this.schedule_autosave(cx);
                cx.notify();
            },
            |this, cx| this.attach_files(cx),
            |this, cx| {
                this.composer.confirm_risky_attachments = !this.composer.confirm_risky_attachments;
                cx.notify();
            },
            |this, draft, cx| {
                let from_email = this
                    .accounts
                    .iter()
                    .find(|a| a.id == draft.account_id)
                    .map(|a| a.email.clone())
                    .unwrap_or_else(|| this.composer.from_email.clone());
                let body = this.vault.load_draft_body(&draft).unwrap_or_default();
                let domains = this
                    .vault
                    .list_known_contact_domains(&draft.account_id)
                    .unwrap_or_default();
                this.composer = ComposerState::from_draft(draft, from_email, body, domains);
                this.pending_sync_inputs = true;
                cx.notify();
            },
            |this, cx| this.save_draft_now(cx),
            |this, cx| {
                this.pending_discard = true;
                cx.notify();
            },
            |this, cx| {
                this.pending_send = true;
                cx.notify();
            },
            cx,
        );

        let shell_for_discard = div()
            .id("comp-win-root")
            .track_focus(&self.focus_handle)
            .capture_key_down(cx.listener(Self::capture_key_down))
            .size_full()
            .flex()
            .flex_col()
            .bg(p.reader)
            .text_color(p.text_primary)
            .child({
                let header_bar = div()
                    .w_full()
                    .px(p.sp(12.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(p.sp(12.5))
                            .text_color(p.text_primary)
                            .child(tr(
                                lang,
                                "Tmail · Encrypted Composer Window",
                                "Tmail · 加密写信窗口",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(p.sp(6.0))
                            .child(
                                div()
                                    .id("comp-win-send")
                                    .px(p.sp(10.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_md)
                                    .bg(p.accent)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                                        window.prevent_default();
                                        cx.stop_propagation();
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.send_and_close(window, cx);
                                    }))
                                    .child(tr(lang, "Send", "发送")),
                            )
                            .child(
                                div()
                                    .id("comp-win-close")
                                    .px(p.sp(8.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                                        window.prevent_default();
                                        cx.stop_propagation();
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.save_draft_now(cx);
                                        window.remove_window();
                                    }))
                                    .child(tr(lang, "Save & Close", "保存并关闭")),
                            ),
                    );
                if self.settings.use_system_titlebar {
                    div()
                        .h(p.sp(40.0))
                        .bg(p.chrome)
                        .border_b_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .items_center()
                        .child(header_bar)
                        .into_any_element()
                } else {
                    TitleBar::new()
                        .h(p.sp(40.0))
                        .bg(p.chrome)
                        .border_b_1()
                        .border_color(p.border_subtle)
                        .child(header_bar)
                        .into_any_element()
                }
            })
            .child(div().flex_1().min_h_0().flex().child(comp_el));
        shell_for_discard.into_any_element()
    }
}

/// Opens an independent `880×680` GPUI composer window when `compose_in_tab == false`.
#[allow(clippy::too_many_arguments)]
pub fn open_standalone_composer_window(
    shell_weak: WeakEntity<TmailShell>,
    vault: LocalMailVault,
    initial: ComposerState,
    focus_body: bool,
    settings: AppSettingsRecord,
    cli_high_contrast: bool,
    accounts: Vec<AccountRecord>,
    saved_drafts: Vec<DraftRecord>,
    pgp_keys: Vec<PgpKeyRecord>,
    smime_certs: Vec<SmimeCertRecord>,
    cx: &mut App,
) -> Result<(), String> {
    let mut base_opts = if settings.use_system_titlebar {
        WindowOptions::default()
    } else {
        TitleBar::window_options()
    };
    let win_title = tr(settings.language, "Tmail — Compose", "Tmail — 写信");
    let tb = base_opts.titlebar.get_or_insert_with(Default::default);
    tb.title = Some(win_title.into());
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(880.0), px(680.0)),
            cx,
        ))),
        window_min_size: Some(size(px(620.0), px(480.0))),
        app_id: Some("tmail-desktop".to_owned()),
        ..base_opts
    };
    cx.open_window(options, move |window, cx| {
        let view = cx.new(|cx| {
            ComposerWindowView::new(
                shell_weak,
                vault,
                initial,
                focus_body,
                settings,
                cli_high_contrast,
                accounts,
                saved_drafts,
                pgp_keys,
                smime_certs,
                window,
                cx,
            )
        });
        cx.new(|cx| Root::new(view, window, cx))
    })
    .map(|_| ())
    .map_err(|err| format!("open standalone composer window failed: {err:#}"))
}
