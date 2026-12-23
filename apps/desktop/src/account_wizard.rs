//! Phase 2 Account Setup & OAuth2 PKCE / App Password Wizard Drawer
//! (strictly token-styled via `TmailPalette`, zero hardcoded hex colors or numeric radii).

use crate::shell::TmailShell;
use crate::theme::TmailPalette;
use gpui::{
    ClipboardItem, Context, Div, Entity, InteractiveElement, ParentElement,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder as _, px,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState};
use mail_core::domain::{AccountEndpointRecord, AccountRecord, AuthMode, UiLanguage};
use mail_core::ledger::provider_preset_for;
use mail_core::presentation::{BadgeTone, tr};

#[derive(Clone)]
pub struct WizardInputHandles {
    pub label: Entity<InputState>,
    pub email: Entity<InputState>,
    pub secret: Entity<InputState>,
    pub imap_host: Entity<InputState>,
    pub imap_port: Entity<InputState>,
    pub smtp_host: Entity<InputState>,
    pub smtp_port: Entity<InputState>,
    pub jmap_url: Entity<InputState>,
}

#[derive(Debug, Clone)]
pub struct AccountWizardState {
    pub open: bool,
    pub editing_account_id: Option<String>,
    pub provider_id: String,
    pub label: String,
    pub email: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_port_text: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_port_text: String,
    pub jmap_session_url: String,
    pub auth_mode: AuthMode,
    pub secret_or_client_id: String,
    pub show_secret: bool,
    pub gmail_testing_mode: bool,
    pub sent_policy_override: Option<String>,
    pub oauth_in_flight: bool,
    pub oauth_authorize_url: Option<String>,
    pub feedback_note: String,
}

impl Default for AccountWizardState {
    fn default() -> Self {
        let preset = provider_preset_for("gmail");
        Self {
            open: false,
            editing_account_id: None,
            provider_id: preset.provider_id.to_owned(),
            label: String::new(),
            email: String::new(),
            imap_host: preset.imap_host.to_owned(),
            imap_port: preset.imap_port,
            imap_port_text: preset.imap_port.to_string(),
            smtp_host: preset.smtp_host.to_owned(),
            smtp_port: preset.smtp_port,
            smtp_port_text: preset.smtp_port.to_string(),
            jmap_session_url: "https://api.fastmail.com/.well-known/jmap".to_owned(),
            auth_mode: AuthMode::OAuth2Pkce,
            secret_or_client_id: String::new(),
            show_secret: false,
            gmail_testing_mode: true,
            sent_policy_override: None,
            oauth_in_flight: false,
            oauth_authorize_url: None,
            feedback_note: "Gmail OAuth2 uses self-supplied Client ID (PKCE + 127.0.0.1:0) or App Password.".to_owned(),
        }
    }
}

impl AccountWizardState {
    pub fn open_for_reauth(
        &mut self,
        account: &AccountRecord,
        endpoint: Option<&AccountEndpointRecord>,
    ) {
        self.open = true;
        self.editing_account_id = Some(account.id.clone());
        self.apply_preset(&account.provider_id);
        self.label = account.label.clone();
        self.email = account.email.clone();
        self.oauth_in_flight = false;
        self.oauth_authorize_url = None;
        if let Some(ep) = endpoint {
            self.imap_host = ep.imap_host.clone();
            self.imap_port = ep.imap_port;
            self.imap_port_text = ep.imap_port.to_string();
            self.smtp_host = ep.smtp_host.clone();
            self.smtp_port = ep.smtp_port;
            self.smtp_port_text = ep.smtp_port.to_string();
            self.auth_mode = ep.auth_mode;
            self.gmail_testing_mode = ep.oauth_testing_mode;
            self.sent_policy_override = account.sent_policy_override.clone();
            if let Some(cid) = &ep.oauth_client_id {
                self.secret_or_client_id = cid.clone();
            } else {
                self.secret_or_client_id.clear();
            }
        }
        self.feedback_note = format!(
            "Re-authorize `{}` via Browser OAuth2 PKCE or update App Password.",
            account.email
        );
    }

    pub fn apply_preset(&mut self, id: &str) {
        if id.eq_ignore_ascii_case("jmap") {
            self.provider_id = "jmap".to_owned();
            self.auth_mode = AuthMode::AppPassword;
            self.feedback_note =
                "Loaded JMAP (RFC 8620/8621) preset · Enter HTTPS Session URL & App Password/Token."
                    .to_owned();
            return;
        }
        let p = provider_preset_for(id);
        self.provider_id = p.provider_id.to_owned();
        self.imap_host = p.imap_host.to_owned();
        self.imap_port = p.imap_port;
        self.imap_port_text = p.imap_port.to_string();
        self.smtp_host = p.smtp_host.to_owned();
        self.smtp_port = p.smtp_port;
        self.smtp_port_text = p.smtp_port.to_string();
        self.auth_mode = if p.supports_oauth2 {
            AuthMode::OAuth2Pkce
        } else {
            AuthMode::AppPassword
        };
        self.feedback_note = format!(
            "Loaded {} preset (IMAP {}:{} / SMTP {}:{} · Strict TLS).",
            p.display_name, p.imap_host, p.imap_port, p.smtp_host, p.smtp_port
        );
    }
}

pub fn render_account_wizard_drawer(
    state: &AccountWizardState,
    lang: UiLanguage,
    inputs: &WizardInputHandles,
    p: &TmailPalette,
    cx: &mut Context<TmailShell>,
) -> Div {
    let presets = [
        ("gmail", "Gmail"),
        ("outlook", "Outlook"),
        ("fastmail", "Fastmail"),
        ("jmap", "JMAP (RFC 8621)"),
        ("qq", tr(lang, "QQ Mail", "QQ 邮箱")),
        ("netease163", tr(lang, "163 Mail", "163 邮箱")),
        ("generic", tr(lang, "Custom", "自定义")),
    ];

    let mut row_presets = div().flex().flex_wrap().gap(px(6.0));
    for (id, label) in presets {
        let active = state.provider_id == id;
        let id_owned = id.to_owned();
        row_presets = row_presets.child(
            div()
                .id(gpui::SharedString::from(format!("wiz-preset-{id}")))
                .px(px(8.0))
                .py(px(4.0))
                .rounded(p.r_md)
                .bg(if active { p.selected } else { p.subtle_fill })
                .border_1()
                .border_color(if active { p.accent } else { p.border_subtle })
                .text_size(px(11.5))
                .text_color(if active { p.accent } else { p.text_primary })
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.wizard.apply_preset(&id_owned);
                    this.sync_wizard_inputs(window, cx);
                    cx.notify();
                }))
                .child(label),
        );
    }

    let is_jmap = state.provider_id == "jmap";
    let is_oauth = !is_jmap && state.auth_mode == AuthMode::OAuth2Pkce;
    let (warn_bg, warn_fg, warn_border) = p.badge_colors(BadgeTone::Warning);

    div()
        .w_full()
        .px(px(16.0))
        .py(px(10.0))
        .bg(p.raised)
        .border_b_1()
        .border_color(p.border_subtle)
        .flex()
        .flex_col()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(13.0))
                        .text_color(p.text_primary)
                        .child(tr(
    lang,
    "Account & Strict TLS / OAuth2 PKCE Wizard",
    "账户与严格 TLS / OAuth2 PKCE 配置向导",
)),
                )
                .child(
                    div()
                        .id("wiz-close")
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(p.r_sm)
                        .bg(p.subtle_fill)
                        .text_size(px(11.0))
                        .text_color(p.text_secondary)
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.wizard.open = false;
                            this.wizard.editing_account_id = None;
                            cx.notify();
                        }))
                        .child(tr(lang, "Close", "关闭")),
                ),
        )
        .child(row_presets)
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(px(8.0))
                .when(!is_jmap, |d| {
                    d.child(
                    div()
                        .id("wiz-auth-oauth")
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(p.r_md)
                        .bg(if is_oauth { p.selected } else { p.subtle_fill })
                        .border_1()
                        .border_color(if is_oauth { p.accent } else { p.border_subtle })
                        .text_size(px(11.0))
                        .text_color(if is_oauth { p.accent } else { p.text_secondary })
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.wizard.auth_mode = AuthMode::OAuth2Pkce;
                            this.sync_wizard_inputs(window, cx);
                            cx.notify();
                        }))
                        .child(tr(lang, "OAuth2 PKCE (127.0.0.1:0)", "OAuth2 PKCE（本地回环）")),
                )
                })
                .child(
                    div()
                        .id("wiz-auth-apppw")
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(p.r_md)
                        .bg(if !is_oauth { p.selected } else { p.subtle_fill })
                        .border_1()
                        .border_color(if !is_oauth { p.accent } else { p.border_subtle })
                        .text_size(px(11.0))
                        .text_color(if !is_oauth { p.accent } else { p.text_secondary })
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.wizard.auth_mode = AuthMode::AppPassword;
                            this.sync_wizard_inputs(window, cx);
                            cx.notify();
                        }))
                        .child(tr(lang, "App Password (AEAD Encrypted)", "应用专用密码（AEAD 加密）")),
                )
                .when(!is_jmap, |d| {
                    d.child(
                    div()
                        .id("wiz-sent-override")
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(p.r_md)
                        .bg(p.subtle_fill)
                        .border_1()
                        .border_color(p.border_subtle)
                        .text_size(px(11.0))
                        .text_color(p.text_secondary)
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.wizard.sent_policy_override =
                                match this.wizard.sent_policy_override.as_deref() {
                                    None => Some("AutoArchivedByServer".to_owned()),
                                    Some("AutoArchivedByServer") => Some("AppendToSent".to_owned()),
                                    _ => None,
                                };
                            cx.notify();
                        }))
                        .child(if lang.is_zh() {
                            let policy_zh = match state.sent_policy_override.as_deref() {
                                Some("AutoArchivedByServer") => "服务端自动归档",
                                Some("AppendToSent") => "客户端追加至已发送",
                                _ => "自动（服务商预设）",
                            };
                            format!("已发送策略：{policy_zh}")
                        } else {
                            format!(
                                "Sent Policy: {}",
                                state
                                    .sent_policy_override
                                    .as_deref()
                                    .unwrap_or("Auto (Provider Table)")
                            )
                        }),
                )
                }),
        )
        .when(state.provider_id == "gmail" && is_oauth, |d| {
            d.child(
                div()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(p.r_md)
                    .bg(warn_bg)
                    .border_1()
                    .border_color(warn_border)
                    .text_size(px(11.0))
                    .text_color(warn_fg)
                    .child(tr(
                        lang,
                        "Gmail OAuth Guide: 1) Create Desktop App OAuth Client ID in Google Cloud Console -> enable Gmail API. 2) Redirect URI binds http://127.0.0.1:0 (RFC 8252). 3) Unverified Testing mode refresh tokens expire every 7 days (or use Gmail App Password).",
                        "Gmail OAuth 引导：1) 在 Google Cloud Console 创建桌面应用 OAuth Client ID 并启用 Gmail API；2) 回调地址绑定 http://127.0.0.1:0（RFC 8252）；3) 未验证测试模式下 Refresh Token 每 7 天过期（或直接使用 Gmail 应用专用密码）。",
                    )),
            )
        })
        .child(
            div()
                .flex()
                .items_center()
                .gap(p.sp(8.0))
                .child(
                    div()
                        .id("wiz-field-label")
                        .w(px(210.0))
                        .px(p.sp(8.0))
                        .py(p.sp(3.0))
                        .rounded(p.r_md)
                        .bg(p.list)
                        .border_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .items_center()
                        .gap(p.sp(6.0))
                        .child(
                            div()
                                .text_size(p.sp(11.0))
                                .text_color(p.text_tertiary)
                                .child(tr(lang, "Label", "名称")),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&inputs.label).small().appearance(false).bordered(false)),
                        ),
                )
                .child(
                    div()
                        .id("wiz-field-email")
                        .flex_1()
                        .min_w_0()
                        .px(p.sp(8.0))
                        .py(p.sp(3.0))
                        .rounded(p.r_md)
                        .bg(p.list)
                        .border_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .items_center()
                        .gap(p.sp(6.0))
                        .child(
                            div()
                                .text_size(p.sp(11.0))
                                .text_color(p.text_tertiary)
                                .child(tr(lang, "Email", "邮箱")),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&inputs.email).small().appearance(false).bordered(false)),
                        ),
                )
                .child(
                    div()
                        .id("wiz-field-secret")
                        .flex_1()
                        .min_w_0()
                        .px(p.sp(8.0))
                        .py(p.sp(3.0))
                        .rounded(p.r_md)
                        .bg(p.list)
                        .border_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .items_center()
                        .gap(p.sp(6.0))
                        .child(
                            div()
                                .text_size(p.sp(11.0))
                                .text_color(p.text_tertiary)
                                .child(if is_jmap {
                                    tr(lang, "Token", "令牌")
                                } else if is_oauth {
                                    tr(lang, "Client ID", "客户端 ID")
                                } else {
                                    tr(lang, "Secret", "密码/授权码")
                                }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&inputs.secret).small().appearance(false).bordered(false)),
                        )
                        .when(!is_oauth, |d| {
                            d.child(
                                div()
                                    .id("wiz-toggle-secret-vis")
                                    .px(p.sp(6.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.wizard.show_secret = !this.wizard.show_secret;
                                        this.sync_wizard_inputs(window, cx);
                                        cx.notify();
                                    }))
                                    .child(if state.show_secret {
                                        tr(lang, "Hide", "隐藏")
                                    } else {
                                        tr(lang, "Show", "显示")
                                    }),
                            )
                        }),
                ),
        )
        .when(!is_jmap, |d| {
            d.child(
                div()
                    .flex()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .id("wiz-field-imap-host")
                            .flex_1()
                            .min_w_0()
                            .px(p.sp(8.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .gap(p.sp(6.0))
                            .child(
                                div()
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_tertiary)
                                    .child("IMAP"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&inputs.imap_host).small().appearance(false).bordered(false)),
                            ),
                    )
                    .child(
                        div()
                            .id("wiz-field-imap-port")
                            .w(px(92.0))
                            .px(p.sp(6.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .gap(p.sp(4.0))
                            .child(
                                div()
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_tertiary)
                                    .child(":"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&inputs.imap_port).small().appearance(false).bordered(false)),
                            ),
                    )
                    .child(
                        div()
                            .id("wiz-field-smtp-host")
                            .flex_1()
                            .min_w_0()
                            .px(p.sp(8.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .gap(p.sp(6.0))
                            .child(
                                div()
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_tertiary)
                                    .child("SMTP"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&inputs.smtp_host).small().appearance(false).bordered(false)),
                            ),
                    )
                    .child(
                        div()
                            .id("wiz-field-smtp-port")
                            .w(px(92.0))
                            .px(p.sp(6.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .gap(p.sp(4.0))
                            .child(
                                div()
                                    .text_size(p.sp(10.5))
                                    .text_color(p.text_tertiary)
                                    .child(":"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&inputs.smtp_port).small().appearance(false).bordered(false)),
                            ),
                    ),
            )
        })
        .when(is_jmap, |d| {
            d.child(
                div()
                    .id("wiz-field-jmap-url")
                    .w_full()
                    .px(p.sp(8.0))
                    .py(p.sp(3.0))
                    .rounded(p.r_md)
                    .bg(p.list)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_tertiary)
                            .child(tr(lang, "JMAP Session URL", "JMAP 会话地址")),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&inputs.jmap_url).small().appearance(false).bordered(false)),
                    ),
            )
        })
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(p.text_secondary)
                        .child(if is_jmap {
                            format!(
                                "JMAP HTTPS ({}) · {}",
                                state.jmap_session_url, state.feedback_note
                            )
                        } else {
                            format!(
                                "IMAP {}:{} · SMTP {}:{} · {}",
                                state.imap_host,
                                state.imap_port,
                                state.smtp_host,
                                state.smtp_port,
                                state.feedback_note
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(6.0))
                        .when(is_oauth && !state.oauth_in_flight, |d| {
                            d.child(
                                div()
                                    .id("wiz-start-oauth")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(p.accent)
                                    .text_size(px(11.5))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.start_wizard_oauth_login(cx);
                                    }))
                                    .child(tr(lang, "Sign in with Browser (OAuth2 PKCE)", "在浏览器中登录（OAuth2 PKCE）")),
                            )
                        })
                        .when(is_oauth && state.oauth_in_flight, |d| {
                            let url_copy = state.oauth_authorize_url.clone();
                            d.child(
                                div()
                                    .id("wiz-cancel-oauth")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(p.status_danger)
                                    .text_size(px(11.5))
                                    .text_color(p.status_danger)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.cancel_wizard_oauth_login(cx);
                                    }))
                                    .child(tr(lang, "Cancel Login", "取消登录")),
                            )
                            .when_some(url_copy, |d2, auth_url| {
                                d2.child(
                                    div()
                                        .id("wiz-copy-oauth-url")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(px(11.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                auth_url.clone(),
                                            ));
                                            this.wizard.feedback_note = tr(
                                                this.settings.language,
                                                "Copied OAuth2 URL to clipboard",
                                                "已复制 OAuth2 授权链接到剪贴板",
                                            )
                                            .to_owned();
                                            cx.notify();
                                        }))
                                        .child(tr(lang, "Copy Auth URL", "复制授权链接")),
                                )
                            })
                        })
                        .child(
                            div()
                                .id("wiz-save-account")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(p.r_md)
                                .bg(p.accent)
                                .text_size(px(11.5))
                                .text_color(p.text_on_accent)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    // Always pull latest values directly from input widgets
                                    // so pasted/autofilled fields are never stale on save.
                                    this.wizard.label = this.wizard_inputs.label.read(cx).value().to_string();
                                    this.wizard.email = this.wizard_inputs.email.read(cx).value().to_string();
                                    this.wizard.secret_or_client_id =
                                        this.wizard_inputs.secret.read(cx).value().to_string();
                                    this.wizard.imap_host =
                                        this.wizard_inputs.imap_host.read(cx).value().to_string();
                                    this.wizard.imap_port_text =
                                        this.wizard_inputs.imap_port.read(cx).value().to_string();
                                    this.wizard.smtp_host =
                                        this.wizard_inputs.smtp_host.read(cx).value().to_string();
                                    this.wizard.smtp_port_text =
                                        this.wizard_inputs.smtp_port.read(cx).value().to_string();
                                    this.wizard.jmap_session_url =
                                        this.wizard_inputs.jmap_url.read(cx).value().to_string();

                                    let cur_lang = this.settings.language;
                                    let custom_label = Some(this.wizard.label.as_str())
                                        .filter(|s| !s.trim().is_empty());
                                    let save_res = if this.wizard.provider_id == "jmap" {
                                        this.vault
                                            .save_jmap_account_endpoint_with_label(
                                                this.wizard.editing_account_id.as_deref(),
                                                custom_label,
                                                &this.wizard.email,
                                                &this.wizard.jmap_session_url,
                                                &this.wizard.secret_or_client_id,
                                            )
                                            .map(|id| (id, true))
                                    } else if this
                                        .wizard
                                        .imap_host
                                        .trim()
                                        .to_ascii_lowercase()
                                        .ends_with(".invalid")
                                        || this
                                            .wizard
                                            .smtp_host
                                            .trim()
                                            .to_ascii_lowercase()
                                            .ends_with(".invalid")
                                    {
                                        Err(tr(
                                            cur_lang,
                                            "Please replace placeholder `.invalid` IMAP/SMTP hostnames with your domain mail server (e.g. imap.yourdomain.com / smtp.yourdomain.com).",
                                            "请将占位符 `.invalid` 替换为域名邮箱真实的 IMAP/SMTP 服务器地址（如 imap.yourdomain.com / smtp.yourdomain.com）。",
                                        )
                                        .to_owned())
                                    } else {
                                        let imap_port = this
                                            .wizard
                                            .imap_port_text
                                            .trim()
                                            .parse::<u16>()
                                            .ok()
                                            .filter(|p| *p > 0);
                                        let smtp_port = this
                                            .wizard
                                            .smtp_port_text
                                            .trim()
                                            .parse::<u16>()
                                            .ok()
                                            .filter(|p| *p > 0);
                                        match (imap_port, smtp_port) {
                                            (Some(ip), Some(sp)) => {
                                                this.wizard.imap_port = ip;
                                                this.wizard.smtp_port = sp;
                                                let cid = if this.wizard.auth_mode
                                                    == AuthMode::OAuth2Pkce
                                                {
                                                    Some(this.wizard.secret_or_client_id.clone())
                                                } else {
                                                    None
                                                };
                                                let is_app_pw =
                                                    this.wizard.auth_mode == AuthMode::AppPassword;
                                                this.vault
                                                    .save_or_update_configured_account_with_label(
                                                        this.wizard.editing_account_id.as_deref(),
                                                        custom_label,
                                                        &this.wizard.provider_id,
                                                        &this.wizard.email,
                                                        &this.wizard.imap_host,
                                                        ip,
                                                        &this.wizard.smtp_host,
                                                        sp,
                                                        this.wizard.auth_mode,
                                                        cid,
                                                        &this.wizard.secret_or_client_id,
                                                        this.wizard.gmail_testing_mode,
                                                        this.wizard.sent_policy_override.clone(),
                                                    )
                                                    .map(|id| (id, is_app_pw))
                                            }
                                            _ => Err(tr(
                                                cur_lang,
                                                "IMAP and SMTP ports must be valid numbers (1–65535).",
                                                "IMAP 与 SMTP 端口必须是 1–65535 之间的有效数字。",
                                            )
                                            .to_owned()),
                                        }
                                    };
                                    match save_res {
                                        Ok((acct_id, trigger_sync)) => {
                                            this.refresh_account_metadata();
                                            if this.settings.auto_sync_idle {
                                                this.restart_idle_watcher(cx);
                                            }
                                            this.active_account_id = Some(acct_id.clone());
                                            this.wizard.open = false;
                                            this.wizard.editing_account_id = None;
                                            this.status_note = if cur_lang.is_zh() {
                                                format!("已加密保存账户 {acct_id}")
                                            } else {
                                                format!("Saved encrypted account {acct_id}")
                                            };
                                            if trigger_sync {
                                                this.trigger_account_sync(acct_id, cx);
                                            }
                                        }
                                        Err(err) => {
                                            this.wizard.feedback_note = err;
                                        }
                                    }
                                    cx.notify();
                                }))
                                .child(tr(lang, "Save Account (Encrypted)", "保存账户（加密）")),
                        ),
                ),
        )
}
