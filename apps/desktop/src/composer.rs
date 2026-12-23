//! Plain Text / Restricted Markdown Composer view (`ui_design_plan_v1.1.md` §5.6)
//! with strict quoted-text escaping, 2s encrypted draft autosave, external-domain
//! recipient flagging, `Bcc` header isolation, and per-image EXIF strip toggles.

use mail_app_host::storage_bridge::{ComposeAttachmentInput, LocalMailVault, OutboundProtectionMode};
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Div, Entity, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState, Textarea, TextareaState};
use mail_core::ScanState;
use mail_core::domain::{AccountRecord, ComposeBodyMode, DraftAttachmentEntry, DraftRecord, UiLanguage};
use mail_core::presentation::{BadgeTone, tr};
use mail_protocol::composer::{
    compile_restricted_markdown_to_email_html, detect_external_or_unseen_recipients,
    escape_markdown_quote,
};
use mail_security::scanner::{ScannerConfig, scan_attachment_bytes};
use std::collections::HashSet;
use std::path::PathBuf;

#[derive(Clone)]
pub struct ComposerInputHandles {
    pub to: Entity<InputState>,
    pub cc: Entity<InputState>,
    pub bcc: Entity<InputState>,
    pub subject: Entity<InputState>,
    pub body: Entity<TextareaState>,
}

pub use mail_core::presentation::{MarkdownFormatAction, append_markdown_snippet};

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ComposeFocusField {
    To,
    Cc,
    Bcc,
    Subject,
    Body,
}

#[derive(Clone)]
pub struct ComposerState {
    pub draft_id: Option<String>,
    pub account_id: String,
    pub from_email: String,
    pub to_input: String,
    pub cc_input: String,
    pub bcc_input: String,
    pub show_cc_bcc: bool,
    pub subject: String,
    pub body_mode: ComposeBodyMode,
    pub body_text: String,
    pub reply_to_message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
    pub attachments: Vec<ComposeAttachmentInput>,
    pub focused_field: ComposeFocusField,
    pub autosave_gen: u64,
    pub autosave_status: String,
    pub confirm_risky_attachments: bool,
    pub protection_mode: OutboundProtectionMode,
    pub error_note: Option<String>,
    pub known_domains: HashSet<String>,
}

impl ComposerState {
    pub fn new_blank(
        account_id: String,
        from_email: String,
        known_domains: HashSet<String>,
    ) -> Self {
        Self {
            draft_id: None,
            account_id,
            from_email,
            to_input: String::new(),
            cc_input: String::new(),
            bcc_input: String::new(),
            show_cc_bcc: false,
            subject: String::new(),
            body_mode: ComposeBodyMode::Markdown,
            body_text: String::new(),
            reply_to_message_id: None,
            in_reply_to: None,
            references: None,
            attachments: Vec::new(),
            focused_field: ComposeFocusField::To,
            autosave_gen: 0,
            autosave_status: "Encrypted draft ready (2s autosave)".to_owned(),
            confirm_risky_attachments: false,
            protection_mode: OutboundProtectionMode::None,
            error_note: None,
            known_domains,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn for_reply(
        account_id: String,
        from_email: String,
        reply_to_message_id: String,
        to_emails: Vec<String>,
        cc_emails: Vec<String>,
        orig_subject: &str,
        orig_sender: &str,
        stage1_plain: &str,
        in_reply_to: Option<String>,
        references: Option<String>,
        known_domains: HashSet<String>,
    ) -> Self {
        let subject = if orig_subject.to_ascii_lowercase().starts_with("re:") {
            orig_subject.to_owned()
        } else {
            format!("Re: {orig_subject}")
        };
        let safe_quote = escape_markdown_quote(stage1_plain);
        let body_text = format!("\n\nOn message from {orig_sender}:\n{safe_quote}");
        let mut st = Self::new_blank(account_id, from_email, known_domains);
        st.to_input = to_emails.join(", ");
        st.cc_input = cc_emails.join(", ");
        st.show_cc_bcc = !st.cc_input.is_empty();
        st.subject = subject;
        st.body_text = body_text;
        st.reply_to_message_id = Some(reply_to_message_id);
        st.in_reply_to = in_reply_to;
        st.references = references;
        st.focused_field = ComposeFocusField::Body;
        st
    }

    #[allow(clippy::too_many_arguments)]
    pub fn for_forward(
        account_id: String,
        from_email: String,
        reply_to_message_id: String,
        orig_subject: &str,
        orig_sender: &str,
        stage1_plain: &str,
        attachments: Vec<ComposeAttachmentInput>,
        known_domains: HashSet<String>,
    ) -> Self {
        let subject = if orig_subject.to_ascii_lowercase().starts_with("fwd:") {
            orig_subject.to_owned()
        } else {
            format!("Fwd: {orig_subject}")
        };
        let safe_quote = escape_markdown_quote(stage1_plain);
        let body_text = format!(
            "\n\n---------- Forwarded message from {orig_sender} ----------\n{safe_quote}"
        );
        let mut st = Self::new_blank(account_id, from_email, known_domains);
        st.subject = subject;
        st.body_text = body_text;
        st.reply_to_message_id = Some(reply_to_message_id);
        st.attachments = attachments;
        st.focused_field = ComposeFocusField::To;
        st
    }

    pub fn from_draft(
        draft: DraftRecord,
        from_email: String,
        body_text: String,
        known_domains: HashSet<String>,
    ) -> Self {
        let to_list: Vec<String> = serde_json::from_str(&draft.to_json).unwrap_or_default();
        let cc_list: Vec<String> = serde_json::from_str(&draft.cc_json).unwrap_or_default();
        let bcc_list: Vec<String> = serde_json::from_str(&draft.bcc_json).unwrap_or_default();
        let att_entries: Vec<DraftAttachmentEntry> =
            serde_json::from_str(&draft.attachments_json).unwrap_or_default();
        let attachments = att_entries
            .into_iter()
            .map(|a| ComposeAttachmentInput {
                filename: a.filename,
                mime_type: a.mime_type,
                size_bytes: a.size_bytes,
                source_blob_uuid: a.source_blob_uuid,
                inline_bytes: Vec::new(),
                keep_image_metadata: a.keep_image_metadata,
                scan_state: a.scan_state,
            })
            .collect();
        let show_cc_bcc = !cc_list.is_empty() || !bcc_list.is_empty();
        Self {
            draft_id: Some(draft.id),
            account_id: draft.account_id,
            from_email,
            to_input: to_list.join(", "),
            cc_input: cc_list.join(", "),
            bcc_input: bcc_list.join(", "),
            show_cc_bcc,
            subject: draft.subject,
            body_mode: draft.body_mode,
            body_text,
            reply_to_message_id: draft.reply_to_message_id,
            in_reply_to: draft.in_reply_to,
            references: draft.references_header,
            attachments,
            focused_field: ComposeFocusField::Body,
            autosave_gen: 0,
            autosave_status: "Loaded encrypted draft".to_owned(),
            confirm_risky_attachments: false,
            protection_mode: OutboundProtectionMode::None,
            error_note: None,
            known_domains,
        }
    }

    pub fn parsed_to(&self) -> Vec<String> {
        split_addresses(&self.to_input)
    }

    pub fn parsed_cc(&self) -> Vec<String> {
        split_addresses(&self.cc_input)
    }

    pub fn parsed_bcc(&self) -> Vec<String> {
        split_addresses(&self.bcc_input)
    }

    pub fn draft_attachment_entries(&self) -> Vec<DraftAttachmentEntry> {
        self.attachments
            .iter()
            .map(|a| DraftAttachmentEntry {
                filename: a.filename.clone(),
                mime_type: a.mime_type.clone(),
                size_bytes: a.size_bytes,
                source_blob_uuid: a.source_blob_uuid.clone(),
                keep_image_metadata: a.keep_image_metadata,
                scan_state: a.scan_state,
            })
            .collect()
    }
}

/// Persists `ComposerState` into the SQLCipher `drafts` table cleanly.
pub fn save_composer_draft(
    vault: &LocalMailVault,
    comp: &mut ComposerState,
    utc_date_enabled: bool,
    strip_exif_default: bool,
) {
    let to = comp.parsed_to();
    let cc = comp.parsed_cc();
    let bcc = comp.parsed_bcc();
    let atts = comp.draft_attachment_entries();
    match vault.save_encrypted_draft(
        comp.draft_id.as_deref(),
        &comp.account_id,
        comp.reply_to_message_id.as_deref(),
        comp.in_reply_to.as_deref(),
        comp.references.as_deref(),
        &to,
        &cc,
        &bcc,
        &comp.subject,
        comp.body_mode,
        &comp.body_text,
        &atts,
        utc_date_enabled,
        strip_exif_default,
    ) {
        Ok(draft) => {
            comp.draft_id = Some(draft.id.clone());
            comp.autosave_status = format!("Encrypted draft saved ({})", draft.id);
        }
        Err(err) => {
            comp.autosave_status = format!("Draft save failed: {err}");
        }
    }
}

/// Reads user-picked local files (<= 25 MiB cap), infers MIME via magic bytes, and AV-scans them.
pub fn read_local_attachment_paths(
    paths: Vec<PathBuf>,
    strip_exif_default: bool,
) -> (Vec<ComposeAttachmentInput>, Vec<String>) {
    let mut added = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(crate::shell::sanitize_suggested_filename)
            .unwrap_or_else(|| "attachment.bin".to_owned());
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("{fname}: {e}"));
                continue;
            }
        };
        if meta.len() as usize > crate::shell::MAX_LOCAL_ATTACHMENT_BYTES {
            errors.push(format!("{fname}: exceeds 25 MiB limit"));
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!("{fname}: {e}"));
                continue;
            }
        };
        let mime = mail_security::infer_local_attachment_mime(&fname, &bytes).to_owned();
        let scan = scan_attachment_bytes(&fname, &bytes, &ScannerConfig::default());
        if scan.state == ScanState::Infected {
            errors.push(format!(
                "{fname}: BLOCKED (AV detected {:?})",
                scan.threat_name
            ));
            continue;
        }
        added.push(ComposeAttachmentInput {
            filename: fname,
            mime_type: mime,
            size_bytes: bytes.len() as u64,
            source_blob_uuid: None,
            inline_bytes: bytes,
            keep_image_metadata: !strip_exif_default,
            scan_state: scan.state,
        });
    }
    (added, errors)
}

fn split_addresses(raw: &str) -> Vec<String> {
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.contains('@'))
        .map(str::to_owned)
        .collect()
}

fn is_image_attachment(att: &ComposeAttachmentInput) -> bool {
    let mime = att.mime_type.to_ascii_lowercase();
    let name = att.filename.to_ascii_lowercase();
    mime.starts_with("image/")
        || name.ends_with(".jpg")
        || name.ends_with(".jpeg")
        || name.ends_with(".png")
        || name.ends_with(".webp")
}

#[allow(clippy::too_many_arguments)]
pub fn render_composer_pane<V: 'static>(
    state: &ComposerState,
    lang: UiLanguage,
    inputs: &ComposerInputHandles,
    accounts: &[AccountRecord],
    drafts: &[DraftRecord],
    contact_suggestions: &[mail_core::domain::ContactRecord],
    utc_date: bool,
    strip_x_mailer: bool,
    pgp_status_hint: Option<&str>,
    p: &TmailPalette,
    on_pick_contact: impl Fn(&mut V, String, &mut Window, &mut Context<V>) + 'static + Clone,
    on_select_account: impl Fn(&mut V, usize, &mut Context<V>) + 'static + Clone,
    on_toggle_cc_bcc: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_mode: impl Fn(&mut V, ComposeBodyMode, &mut Context<V>) + 'static + Clone,
    on_format_markdown: impl Fn(&mut V, MarkdownFormatAction, &mut Window, &mut Context<V>) + 'static + Clone,
    on_toggle_pgp: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_att_exif: impl Fn(&mut V, usize, &mut Context<V>) + 'static + Clone,
    on_remove_att: impl Fn(&mut V, usize, &mut Context<V>) + 'static + Clone,
    on_attach_files: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_toggle_risky_ack: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_load_draft: impl Fn(&mut V, DraftRecord, &mut Context<V>) + 'static + Clone,
    on_save_draft_now: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_discard: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_send: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    cx: &mut Context<V>,
) -> AnyElement {
    let all_rcpts: Vec<String> = state
        .parsed_to()
        .into_iter()
        .chain(state.parsed_cc())
        .chain(state.parsed_bcc())
        .collect();
    let external_flags = detect_external_or_unseen_recipients(
        &state.from_email,
        &all_rcpts,
        &state.known_domains,
    );

    let (warn_bg, warn_fg, warn_border) = p.badge_colors(BadgeTone::Warning);
    let (danger_bg, danger_fg, danger_border) = p.badge_colors(BadgeTone::Danger);
    let (ok_bg, ok_fg, ok_border) = p.badge_colors(BadgeTone::Success);

    let field_box = |id: &'static str,
                     label: &'static str,
                     input_state: &Entity<InputState>,
                     dashed_external: bool| {
        div()
            .id(id)
            .px(p.sp(10.0))
            .py(p.sp(4.0))
            .rounded(p.r_md)
            .bg(p.list)
            .border_1()
            .border_color(if dashed_external {
                p.status_warning
            } else {
                p.border_subtle
            })
            .flex()
            .items_center()
            .gap(p.sp(8.0))
            .child(
                div()
                    .w(p.sp(64.0))
                    .text_size(p.sp(11.5))
                    .text_color(p.text_tertiary)
                    .child(label),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(Input::new(input_state).small().appearance(false).bordered(false)),
            )
    };

    let compiled_preview = if state.body_mode == ComposeBodyMode::Markdown {
        Some(compile_restricted_markdown_to_email_html(&state.body_text))
    } else {
        None
    };

    let has_infected = state
        .attachments
        .iter()
        .any(|a| a.scan_state == ScanState::Infected);
    let has_risky = state.attachments.iter().any(|a| {
        !matches!(
            a.scan_state,
            ScanState::EngineVerifiedNoDetection | ScanState::Infected
        )
    });

    let mut root = div()
        .id("composer-scroll")
        .overflow_y_scroll()
        .flex_1()
        .min_w_0()
        .h_full()
        .p(px(18.0))
        .bg(p.reader)
        .flex()
        .flex_col()
        .gap(px(12.0));

    // Top bar: title + account pills + Save/Send
    let mut acct_row = div().flex().flex_wrap().items_center().gap(px(6.0));
    for (idx, acct) in accounts.iter().enumerate() {
        let active = acct.id == state.account_id;
        let cb_acct = on_select_account.clone();
        acct_row = acct_row.child(
            div()
                .id(("comp-acct", idx))
                .px(px(8.0))
                .py(px(4.0))
                .rounded(p.r_md)
                .bg(if active { p.selected } else { p.subtle_fill })
                .border_1()
                .border_color(if active { p.accent } else { p.border_subtle })
                .flex()
                .items_center()
                .gap(px(6.0))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| cb_acct(this, idx, cx)))
                .child(
                    div()
                        .size(px(8.0))
                        .rounded(p.r_pill)
                        .bg(p.account_color(acct.color_index as usize)),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(if active { p.accent } else { p.text_primary })
                        .child(acct.email.clone()),
                ),
        );
    }

    let cb_save = on_save_draft_now.clone();
    let cb_discard = on_discard.clone();
    let cb_send = on_send.clone();

    root = root.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(
                        div()
                            .text_size(px(16.0))
                            .text_color(p.text_primary)
                            .child(if state.draft_id.is_some() {
                                tr(lang, "Compose (Encrypted Draft)", "写信（加密草稿）")
                            } else {
                                tr(lang, "New Encrypted Email", "新建加密邮件")
                            }),
                    )
                    .child(acct_row),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("comp-btn-save-draft")
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .text_size(px(11.5))
                            .text_color(p.text_primary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_save(this, cx)))
                            .child(tr(lang, "Save Draft", "保存草稿")),
                    )
                    .child(
                        div()
                            .id("comp-btn-discard")
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .text_size(px(11.5))
                            .text_color(p.text_secondary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_discard(this, cx)))
                            .child(tr(lang, "Close / Discard", "关闭 / 放弃")),
                    )
                    .child(
                        div()
                            .id("comp-btn-send")
                            .px(px(12.0))
                            .py(px(4.0))
                            .rounded(p.r_md)
                            .bg(if has_infected { p.subtle_fill } else { p.accent })
                            .text_size(px(12.0))
                            .text_color(if has_infected {
                                p.status_danger
                            } else {
                                p.text_on_accent
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_send(this, cx)))
                            .child(tr(lang, "Send (Ctrl+Enter)", "发送 (Ctrl+Enter)")),
                    ),
            ),
    );

    if !drafts.is_empty() {
        let mut drow = div().flex().flex_wrap().items_center().gap(px(6.0)).child(
            div()
                .text_size(px(11.0))
                .text_color(p.text_tertiary)
                .child(tr(lang, "Saved Drafts:", "已存草稿：")),
        );
        for (idx, d) in drafts.iter().take(4).enumerate() {
            let d_clone = d.clone();
            let cb_d = on_load_draft.clone();
            let subj = if d.subject.trim().is_empty() {
                tr(lang, "(Untitled Draft)", "（无标题草稿）").to_owned()
            } else {
                d.subject.chars().take(28).collect()
            };
            drow = drow.child(
                div()
                    .id(("comp-draft-chip", idx))
                    .px(px(8.0))
                    .py(px(2.0))
                    .rounded(p.r_sm)
                    .bg(p.subtle_fill)
                    .border_1()
                    .border_color(p.border_subtle)
                    .text_size(px(11.0))
                    .text_color(p.text_secondary)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cb_d(this, d_clone.clone(), cx);
                    }))
                    .child(subj),
            );
        }
        root = root.child(drow);
    }

    if let Some(err) = &state.error_note {
        root = root.child(
            div()
                .px(px(10.0))
                .py(px(6.0))
                .rounded(p.r_md)
                .bg(danger_bg)
                .border_1()
                .border_color(danger_border)
                .text_size(px(12.0))
                .text_color(danger_fg)
                .child(err.clone()),
        );
    }

    let existing_to: std::collections::HashSet<String> = state
        .parsed_to()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let active_tok = state
        .to_input
        .rsplit_once(',')
        .map(|(_, tail)| tail.trim().to_ascii_lowercase())
        .unwrap_or_else(|| state.to_input.trim().to_ascii_lowercase());
    let matched_contacts: Vec<&mail_core::domain::ContactRecord> = contact_suggestions
        .iter()
        .filter(|c| {
            let em = c.email.trim().to_ascii_lowercase();
            if em.is_empty() || existing_to.contains(&em) {
                return false;
            }
            if active_tok.is_empty() {
                true
            } else {
                em.contains(&active_tok)
                    || c.display_name.to_ascii_lowercase().contains(&active_tok)
            }
        })
        .take(6)
        .collect();

    // Header fields
    let cb_cc = on_toggle_cc_bcc.clone();
    root = root.child(
        div()
            .p(px(12.0))
            .rounded(p.r_lg)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div().flex_1().min_w_0().child(field_box(
                            "comp-field-to",
                            tr(lang, "To", "收件人"),
                            &inputs.to,
                            !external_flags.is_empty(),
                        )),
                    )
                    .child(
                        div()
                            .id("comp-toggle-cc-bcc")
                            .px(p.sp(8.0))
                            .py(p.sp(6.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .text_size(p.sp(11.0))
                            .text_color(p.text_secondary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_cc(this, cx)))
                            .child(if state.show_cc_bcc {
                                tr(lang, "Hide Cc/Bcc", "隐藏抄送/密送")
                            } else {
                                tr(lang, "Cc / Bcc", "抄送 / 密送")
                            }),
                    ),
            )
            .when(state.show_cc_bcc, |d| {
                d.child(field_box(
                    "comp-field-cc",
                    tr(lang, "Cc", "抄送"),
                    &inputs.cc,
                    false,
                ))
                .child(field_box(
                    "comp-field-bcc",
                    tr(lang, "Bcc", "密送"),
                    &inputs.bcc,
                    false,
                ))
            })
            .when(!matched_contacts.is_empty(), |d| {
                let mut crow = div().flex().flex_wrap().items_center().gap(p.sp(5.0)).child(
                    div()
                        .text_size(p.sp(10.5))
                        .text_color(p.text_tertiary)
                        .child(tr(lang, "Contacts:", "联系人：")),
                );
                for (cidx, c) in matched_contacts.iter().enumerate() {
                    let pick_email = c.email.clone();
                    let label = if c.display_name.trim().is_empty()
                        || c.display_name.eq_ignore_ascii_case(&c.email)
                    {
                        c.email.clone()
                    } else {
                        format!("{} <{}>", c.display_name.trim(), c.email.trim())
                    };
                    let cb_pick = on_pick_contact.clone();
                    crow = crow.child(
                        div()
                            .id(("comp-cnt-sug", cidx))
                            .px(p.sp(7.0))
                            .py(p.sp(2.0))
                            .rounded(p.r_pill)
                            .bg(p.subtle_fill)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(10.5))
                            .text_color(p.accent)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, win, cx| {
                                cb_pick(this, pick_email.clone(), win, cx);
                            }))
                            .child(label),
                    );
                }
                d.child(crow)
            })
            .when(!external_flags.is_empty(), |d| {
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
                        .child(if lang.is_zh() {
                            format!("外部 / 首次联系域名：{}", external_flags.join(", "))
                        } else {
                            format!(
                                "External / First-Contact Domains: {}",
                                external_flags.join(", ")
                            )
                        }),
                )
            })
            .child(field_box(
                "comp-field-subject",
                tr(lang, "Subject", "主题"),
                &inputs.subject,
                false,
            )),
    );

    // Editor toolbar (Plain vs Markdown + OpenPGP + real file attachment picker)
    let cb_md = on_set_mode.clone();
    let cb_pt = on_set_mode.clone();
    let cb_pgp = on_toggle_pgp.clone();
    let cb_attach = on_attach_files.clone();
    root = root.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("comp-mode-md")
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(p.r_sm)
                            .bg(if state.body_mode == ComposeBodyMode::Markdown {
                                p.selected
                            } else {
                                p.subtle_fill
                            })
                            .border_1()
                            .border_color(if state.body_mode == ComposeBodyMode::Markdown {
                                p.accent
                            } else {
                                p.border_subtle
                            })
                            .text_size(px(11.5))
                            .text_color(if state.body_mode == ComposeBodyMode::Markdown {
                                p.accent
                            } else {
                                p.text_primary
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_md(this, ComposeBodyMode::Markdown, cx);
                            }))
                            .child(tr(lang, "Markdown + Preview", "Markdown + 预览")),
                    )
                    .child(
                        div()
                            .id("comp-mode-plain")
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(p.r_sm)
                            .bg(if state.body_mode == ComposeBodyMode::PlainText {
                                p.selected
                            } else {
                                p.subtle_fill
                            })
                            .border_1()
                            .border_color(if state.body_mode == ComposeBodyMode::PlainText {
                                p.accent
                            } else {
                                p.border_subtle
                            })
                            .text_size(px(11.5))
                            .text_color(if state.body_mode == ComposeBodyMode::PlainText {
                                p.accent
                            } else {
                                p.text_primary
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_pt(this, ComposeBodyMode::PlainText, cx);
                            }))
                            .child(tr(lang, "Plain Text Only", "仅纯文本")),
                    )
                    .child(
                        div()
                            .id("comp-toggle-pgp-mime")
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(p.r_sm)
                            .bg(if state.protection_mode != OutboundProtectionMode::None {
                                p.selected
                            } else {
                                p.subtle_fill
                            })
                            .border_1()
                            .border_color(if state.protection_mode != OutboundProtectionMode::None {
                                p.accent
                            } else {
                                p.border_subtle
                            })
                            .text_size(px(11.5))
                            .text_color(if state.protection_mode != OutboundProtectionMode::None {
                                p.accent
                            } else {
                                p.text_primary
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cb_pgp(this, cx);
                            }))
                            .child(match state.protection_mode {
                                OutboundProtectionMode::None => {
                                    tr(lang, "Encrypt: Off", "加密：关闭")
                                }
                                OutboundProtectionMode::PgpMime => {
                                    tr(lang, "PGP/MIME + RFC 9788 ✓", "PGP/MIME + RFC 9788 已启用")
                                }
                                OutboundProtectionMode::Smime => {
                                    tr(lang, "S/MIME 4.0 + RFC 9788 ✓", "S/MIME 4.0 + RFC 9788 已启用")
                                }
                            }),
                    ),
            )
            .child(
                div()
                    .id("comp-attach-files")
                    .px(p.sp(10.0))
                    .py(p.sp(4.0))
                    .rounded(p.r_sm)
                    .bg(p.subtle_fill)
                    .border_1()
                    .border_color(p.border_subtle)
                    .text_size(p.sp(11.5))
                    .text_color(p.text_primary)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| cb_attach(this, cx)))
                    .child(tr(lang, "+ Attach Files…", "+ 添加附件…")),
            ),
    );

    // Split editor + live safe Markdown preview
    let mut editor_box = div()
        .id("comp-field-body")
        .flex_1()
        .min_w_0()
        .min_h(p.sp(240.0))
        .p(p.sp(10.0))
        .rounded(p.r_lg)
        .bg(p.list)
        .border_1()
        .border_color(p.border_subtle)
        .flex()
        .flex_col()
        .gap(p.sp(6.0))
        .child(
            div()
                .text_size(p.sp(11.0))
                .text_color(p.text_tertiary)
                .child(tr(
    lang,
    "Body Editor (CJK IME + selection + clipboard; quoted text escaped)",
    "正文编辑器（支持中文输入法、选区与剪贴板；引用文本自动转义）",
)),
        );
    if state.body_mode == ComposeBodyMode::Markdown {
        let fmt_buttons = [
            ("fmt-bold", tr(lang, "B", "粗体"), MarkdownFormatAction::Bold),
            ("fmt-italic", tr(lang, "I", "斜体"), MarkdownFormatAction::Italic),
            ("fmt-code", tr(lang, "Code", "代码"), MarkdownFormatAction::Code),
            ("fmt-quote", tr(lang, "> Quote", "> 引用"), MarkdownFormatAction::Quote),
            ("fmt-list", tr(lang, "- List", "- 列表"), MarkdownFormatAction::BulletList),
            ("fmt-link", tr(lang, "Link", "链接"), MarkdownFormatAction::Link),
        ];
        editor_box = editor_box.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(p.sp(4.0))
                .children(fmt_buttons.into_iter().map(|(bid, lbl, act)| {
                    let cb = on_format_markdown.clone();
                    div()
                        .id(bid)
                        .px(p.sp(6.0))
                        .py(p.sp(2.0))
                        .rounded(p.r_sm)
                        .bg(p.subtle_fill)
                        .border_1()
                        .border_color(p.border_subtle)
                        .text_size(p.sp(10.5))
                        .text_color(p.text_primary)
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cb(this, act, window, cx);
                        }))
                        .child(lbl)
                })),
        );
    }
    editor_box = editor_box.child(
        Textarea::new(&inputs.body)
            .h(p.sp(220.0))
            .appearance(false)
            .bordered(false),
    );

    let mut editor_row = div().flex().gap(px(12.0)).child(editor_box);
    if let Some(comp) = compiled_preview {
        editor_row = editor_row.child(render_markdown_visual_preview(
            &state.body_text,
            comp.link_targets.len(),
            lang,
            p,
        ));
    }
    root = root.child(editor_row);

    // Attachment tray with EXIF strip toggle and forwarding redlines
    if !state.attachments.is_empty() {
        let mut tray = div()
            .p(px(10.0))
            .rounded(p.r_md)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .gap(px(8.0));
        if has_infected {
            tray = tray.child(
                div()
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(p.r_sm)
                    .bg(danger_bg)
                    .text_size(px(11.5))
                    .text_color(danger_fg)
                    .child(tr(
    lang,
    "BLOCKED: Contains `Infected` attachment — remove it before sending/forwarding.",
    "已拦截：包含恶意附件（Infected）— 请在发送或转发前移除。",
)),
            );
        } else if has_risky {
            let cb_ack = on_toggle_risky_ack.clone();
            tray = tray.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(p.r_sm)
                    .bg(warn_bg)
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(warn_fg)
                            .child(tr(
    lang,
    "Forwarding non-verified attachments requires confirmation.",
    "转发未验证附件需要二次确认。",
)),
                    )
                    .child(
                        div()
                            .id("comp-ack-risky-att")
                            .px(px(8.0))
                            .py(px(2.0))
                            .rounded(p.r_sm)
                            .bg(p.chrome)
                            .text_size(px(11.0))
                            .text_color(p.text_primary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_ack(this, cx)))
                            .child(if state.confirm_risky_attachments {
                                tr(lang, "Confirmed ✓", "已确认 ✓")
                            } else {
                                tr(lang, "Confirm Forwarding Risk", "确认转发风险")
                            }),
                    ),
            );
        }

        let mut cards = div().flex().flex_wrap().gap(px(8.0));
        for (idx, att) in state.attachments.iter().enumerate() {
            let is_img = is_image_attachment(att);
            let cb_exif = on_toggle_att_exif.clone();
            let cb_rm = on_remove_att.clone();
            cards = cards.child(
                div()
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(p.r_md)
                    .bg(p.list)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(p.text_primary)
                            .child(format!(
                                "{} ({})",
                                att.filename,
                                mail_core::presentation::scan_state_label(lang, att.scan_state)
                            )),
                    )
                    .when(is_img, |d| {
                        let ex_id = SharedString::from(format!("comp-att-exif-{idx}"));
                        let (bg, fg, bdr) = if att.keep_image_metadata {
                            (warn_bg, warn_fg, warn_border)
                        } else {
                            (ok_bg, ok_fg, ok_border)
                        };
                        d.child(
                            div()
                                .id(ex_id)
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(p.r_sm)
                                .bg(bg)
                                .border_1()
                                .border_color(bdr)
                                .text_size(px(10.5))
                                .text_color(fg)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cb_exif(this, idx, cx);
                                }))
                                .child(if att.keep_image_metadata {
                                    tr(lang, "Keep EXIF Metadata", "保留 EXIF 元数据")
                                } else {
                                    tr(lang, "EXIF Stripped ✓", "已剥离 EXIF ✓")
                                }),
                        )
                    })
                    .child({
                        let rm_id = SharedString::from(format!("comp-att-rm-{idx}"));
                        div()
                            .id(rm_id)
                            .px(px(5.0))
                            .py(px(2.0))
                            .rounded(p.r_sm)
                            .bg(p.subtle_fill)
                            .text_size(px(10.5))
                            .text_color(p.text_secondary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_rm(this, idx, cx)))
                            .child("x")
                    }),
            );
        }
        tray = tray.child(cards);
        root = root.child(tray);
    }

    // Outbound privacy footer bar
    root = root.child(
        div()
            .p(px(10.0))
            .rounded(p.r_md)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(6.0))
                    .child(privacy_chip(
                        p,
                        if utc_date {
                            tr(lang, "UTC (+0000) Date ✓", "UTC (+0000) 时间 ✓")
                        } else {
                            tr(lang, "Local Date", "本地时间")
                        },
                    ))
                    .child(privacy_chip(
                        p,
                        tr(lang, "Anonymous Message-ID ✓", "匿名 Message-ID ✓"),
                    ))
                    .child(privacy_chip(
                        p,
                        if strip_x_mailer {
                            tr(lang, "No X-Mailer ✓", "隐藏 X-Mailer ✓")
                        } else {
                            tr(lang, "X-Mailer Enabled", "发送 X-Mailer")
                        },
                    ))
                    .when_some(pgp_status_hint, |d, hint| {
                        d.child(privacy_chip(p, hint))
                    }),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(p.text_secondary)
                    .child(state.autosave_status.clone()),
            ),
    );

    root.into_any_element()
}

fn render_markdown_visual_preview(
    raw_md: &str,
    safe_link_count: usize,
    lang: UiLanguage,
    p: &TmailPalette,
) -> Div {
    let mut panel = div()
        .flex_1()
        .min_w_0()
        .min_h(px(220.0))
        .p(px(12.0))
        .rounded(p.r_lg)
        .bg(p.raised)
        .border_1()
        .border_color(p.border_subtle)
        .flex()
        .flex_col()
        .gap(px(5.0))
        .child(
            div()
                .text_size(px(11.0))
                .text_color(p.accent)
                .child(if lang.is_zh() {
                    format!("Markdown 实时预览（安全链接：{safe_link_count}）")
                } else {
                    format!("Markdown Live Preview (safe links: {safe_link_count})")
                }),
        );

    let normalized = raw_md.replace("\r\n", "\n");
    if normalized.trim().is_empty() {
        return panel.child(
            div()
                .text_size(px(11.5))
                .text_color(p.text_tertiary)
                .child(tr(
                    lang,
                    "Formatted preview appears here as you type.",
                    "输入正文后将在此实时显示排版预览。",
                )),
        );
    }

    let mut in_code = false;
    let mut code_lines = Vec::new();
    let lines: Vec<&str> = normalized.lines().collect();
    let mut i = 0usize;
    while i < lines.len() && i < 160 {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("```") {
            if in_code {
                panel = panel.child(
                    div()
                        .p(px(6.0))
                        .rounded(p.r_sm)
                        .bg(p.chrome)
                        .text_size(px(11.0))
                        .text_color(p.text_primary)
                        .child(code_lines.join("\n")),
                );
                code_lines.clear();
                in_code = false;
            } else {
                in_code = true;
            }
            i += 1;
            continue;
        }
        if in_code {
            code_lines.push(lines[i]);
            i += 1;
            continue;
        }
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if trimmed == "---" || trimmed == "***" || trimmed == "___" {
            panel = panel.child(div().w_full().h(px(1.0)).bg(p.border_subtle).my(px(2.0)));
            i += 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# ") {
            panel = panel.child(
                div()
                    .text_size(px(16.0))
                    .text_color(p.text_primary)
                    .child(rest.to_owned()),
            );
        } else if let Some(rest) = trimmed.strip_prefix("## ") {
            panel = panel.child(
                div()
                    .text_size(px(14.5))
                    .text_color(p.text_primary)
                    .child(rest.to_owned()),
            );
        } else if let Some(rest) = trimmed.strip_prefix("### ") {
            panel = panel.child(
                div()
                    .text_size(px(13.0))
                    .text_color(p.text_primary)
                    .child(rest.to_owned()),
            );
        } else if trimmed.starts_with("> ") {
            panel = panel.child(
                div()
                    .pl(px(8.0))
                    .border_l_2()
                    .border_color(p.border_subtle)
                    .text_size(px(11.5))
                    .text_color(p.text_secondary)
                    .child(trimmed.strip_prefix("> ").unwrap_or(trimmed).to_owned()),
            );
        } else if trimmed.starts_with('|') && trimmed.ends_with('|') {
            let cells: Vec<&str> = trimmed
                .trim_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            let is_sep = cells
                .iter()
                .all(|c| !c.is_empty() && c.bytes().all(|b| b == b'-' || b == b':'));
            if !is_sep {
                let mut row = div().flex().w_full().border_b_1().border_color(p.border_subtle);
                for cell in cells {
                    row = row.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(6.0))
                            .py(px(2.0))
                            .text_size(px(11.0))
                            .text_color(p.text_primary)
                            .child(cell.to_owned()),
                    );
                }
                panel = panel.child(row);
            }
        } else if let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            panel = panel.child(
                div()
                    .pl(px(8.0))
                    .text_size(px(11.5))
                    .text_color(p.text_primary)
                    .child(format!("• {rest}")),
            );
        } else {
            panel = panel.child(
                div()
                    .text_size(px(11.5))
                    .text_color(p.text_secondary)
                    .child(trimmed.to_owned()),
            );
        }
        i += 1;
    }
    if in_code && !code_lines.is_empty() {
        panel = panel.child(
            div()
                .p(px(6.0))
                .rounded(p.r_sm)
                .bg(p.chrome)
                .text_size(px(11.0))
                .text_color(p.text_primary)
                .child(code_lines.join("\n")),
        );
    }
    panel
}

fn privacy_chip(p: &TmailPalette, label: &str) -> Div {
    div()
        .px(px(7.0))
        .py(px(2.0))
        .rounded(p.r_sm)
        .bg(p.subtle_fill)
        .border_1()
        .border_color(p.border_subtle)
        .text_size(px(11.0))
        .text_color(p.text_secondary)
        .child(label.to_owned())
}
