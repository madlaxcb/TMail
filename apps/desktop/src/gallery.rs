//! Shared Trust Strip / Attachment / Link-Bubble UI helpers plus the `--gallery`
//! showcase of the five core Tmail security & layout components.

use mail_app_host::fixtures::seed_messages;
use crate::icons::{
    ICON_PAPERCLIP, ICON_SHIELD_ALERT, ICON_STAR, lucide_icon, status_badge_icon_path,
};
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use mail_core::ScanState;
use mail_core::domain::UiLanguage;
use mail_core::ipc::{AttachmentMeta, LinkHitTarget};
use mail_core::presentation::{
    BadgeTone, MessageDensity, MessageRow, StatusBadge, scan_badge_display_localized, tr,
};
use mail_security::visualize_bidi_controls;

/// Renders a semantic pill badge derived strictly from `mail-core::presentation::StatusBadge`.
/// Only `ScanState::EngineVerifiedNoDetection` renders `BadgeTone::Success` (green).
pub fn render_status_pill(palette: &TmailPalette, badge: StatusBadge) -> Div {
    let (bg, fg, border) = palette.badge_colors(badge.tone);
    div()
        .flex()
        .items_center()
        .gap(px(5.0))
        .px(px(8.0))
        .py(px(3.0))
        .rounded(palette.r_pill)
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_size(palette.sp(11.0))
        .text_color(fg)
        .child(lucide_icon(
            status_badge_icon_path(badge.icon),
            palette.sp(12.0),
            fg,
        ))
        .child(badge.label)
}

/// Renders the Trust Strip in §6.1 fixed order: Auth -> Remote Content -> Render Mode -> Scan Badge.
/// Green (`BadgeTone::Success`) appears ONLY for verified Auth or `EngineVerifiedNoDetection`.
#[allow(clippy::too_many_arguments)]
pub fn render_trust_strip(
    palette: &TmailPalette,
    lang: UiLanguage,
    spf_pass: bool,
    dkim_pass: bool,
    dmarc_pass: bool,
    phishing_warning: bool,
    remote_count: u32,
    remote_loaded: bool,
    plain_text_mode: bool,
    scan_state: Option<ScanState>,
) -> Div {
    render_trust_strip_with_remote_node(
        palette,
        lang,
        spf_pass,
        dkim_pass,
        dmarc_pass,
        phishing_warning,
        remote_count,
        remote_loaded,
        plain_text_mode,
        scan_state,
        None,
    )
}

/// Renders the Trust Strip allowing the caller to supply an interactive remote-images chip.
#[allow(clippy::too_many_arguments)]
pub fn render_trust_strip_with_remote_node(
    palette: &TmailPalette,
    lang: UiLanguage,
    spf_pass: bool,
    dkim_pass: bool,
    dmarc_pass: bool,
    phishing_warning: bool,
    remote_count: u32,
    remote_loaded: bool,
    plain_text_mode: bool,
    scan_state: Option<ScanState>,
    remote_node: Option<gpui::AnyElement>,
) -> Div {
    let pill = |tone: BadgeTone, label: String| {
        let (bg, fg, border) = palette.badge_colors(tone);
        div()
            .px(px(7.0))
            .py(px(2.0))
            .rounded(palette.r_sm)
            .bg(bg)
            .border_1()
            .border_color(border)
            .text_size(px(11.0))
            .text_color(fg)
            .child(label)
    };

    // 1) Auth signal (strictly whitelisted provider verified vs unverified vs DMARC fail)
    let auth_chip = if phishing_warning && !dmarc_pass {
        pill(
            BadgeTone::Danger,
            tr(
                lang,
                "DMARC Failed · Possible Spoof",
                "DMARC 校验失败 · 疑似伪造发件人",
            )
            .to_owned(),
        )
    } else if spf_pass && dkim_pass && dmarc_pass {
        pill(
            BadgeTone::Success,
            tr(
                lang,
                "Verified Auth (SPF/DKIM/DMARC · links still untrusted)",
                "认证已通过（SPF/DKIM/DMARC · 链接仍需警惕）",
            )
            .to_owned(),
        )
    } else {
        pill(
            BadgeTone::Neutral,
            tr(lang, "Source Unverified", "来源未验证").to_owned(),
        )
    };

    // 2) Remote content signal
    let remote_chip = if remote_count == 0 {
        pill(
            BadgeTone::Neutral,
            tr(lang, "0 Remote Resources", "无远程资源").to_owned(),
        )
    } else if remote_loaded {
        pill(
            BadgeTone::Neutral,
            if lang.is_zh() {
                format!("已通过隐私代理加载 {remote_count} 张远程图片")
            } else {
                format!("Loaded {remote_count} Remote Image(s) via Privacy Proxy")
            },
        )
    } else {
        pill(
            BadgeTone::Privacy,
            if lang.is_zh() {
                format!("已拦截 {remote_count} 张远程图片")
            } else {
                format!("Blocked {remote_count} Remote Image(s)")
            },
        )
    };

    // 3) Render mode signal
    let mode_chip = if plain_text_mode {
        pill(
            BadgeTone::Neutral,
            tr(lang, "Plain Text View", "纯文本视图").to_owned(),
        )
    } else {
        pill(
            BadgeTone::Neutral,
            tr(lang, "Safe Render · No JS", "安全渲染 · 无脚本").to_owned(),
        )
    };

    let mut strip = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(6.0))
        .child(auth_chip);
    if let Some(node) = remote_node {
        strip = strip.child(node);
    } else {
        strip = strip.child(remote_chip);
    }
    strip = strip.child(mode_chip);

    if let Some(state) = scan_state {
        strip = strip.child(render_status_pill(
            palette,
            StatusBadge::from_localized(lang, state),
        ));
    }
    strip
}

/// Renders one attachment chip with visible Bidi marker neutralization and honest scan status
/// (green `BadgeTone::Success` strictly requires `EngineVerifiedNoDetection` and includes engine name).
pub fn render_attachment_chip(
    palette: &TmailPalette,
    lang: UiLanguage,
    att: &AttachmentMeta,
) -> Div {
    let display_name = visualize_bidi_controls(&att.filename);
    let (badge, badge_label) = scan_badge_display_localized(
        lang,
        att.scan_state,
        att.scan_engine.as_deref(),
        att.scan_detail.as_deref(),
    );
    let size_kib = (att.size_bytes / 1024).max(1);
    let (pill_bg, pill_fg, pill_border) = palette.badge_colors(badge.tone);

    let mut chip = div()
        .flex()
        .items_center()
        .gap(px(8.0))
        .px(px(10.0))
        .py(px(6.0))
        .rounded(palette.r_md)
        .bg(palette.raised)
        .border_1()
        .border_color(if att.has_bidi_override {
            palette.status_warning
        } else {
            palette.border_subtle
        })
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(palette.text_primary)
                        .child(display_name),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(palette.text_secondary)
                        .child(format!("{} · {} KiB", att.mime_type, size_kib)),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(5.0))
                .px(px(8.0))
                .py(px(3.0))
                .rounded(palette.r_pill)
                .bg(pill_bg)
                .border_1()
                .border_color(pill_border)
                .text_size(palette.sp(11.0))
                .text_color(pill_fg)
                .child(lucide_icon(
                    status_badge_icon_path(badge.icon),
                    palette.sp(12.0),
                    pill_fg,
                ))
                .child(badge_label),
        );

    if att.has_bidi_override {
        let (bg, fg, border) = palette.badge_colors(BadgeTone::Warning);
        chip = chip.child(
            div()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(palette.r_sm)
                .bg(bg)
                .border_1()
                .border_color(border)
                .text_size(px(11.0))
                .text_color(fg)
                .child(tr(
                    lang,
                    "Bidi Override Neutralized",
                    "已隔离 Bidi 字符反转伪装",
                )),
        );
    }

    chip
}

/// Renders a global Fail-Closed or Circuit-Breaker warning banner.
pub fn render_fail_closed_banner(
    palette: &TmailPalette,
    title: &str,
    detail: &str,
    tone: BadgeTone,
) -> Div {
    let (bg, fg, border) = palette.badge_colors(tone);
    div()
        .w_full()
        .px(px(12.0))
        .py(px(8.0))
        .bg(bg)
        .border_b_1()
        .border_color(border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(fg)
                        .child(title.to_owned()),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(palette.text_secondary)
                        .child(detail.to_owned()),
                ),
        )
}

/// Renders a single virtualized message list row honoring `84 / 60 / 34` px density height.
pub fn render_message_row(
    palette: &TmailPalette,
    row: &MessageRow,
    density: MessageDensity,
    selected: bool,
) -> Div {
    render_message_row_threaded(palette, row, density, selected, 0, None)
}

/// Threaded variant of `render_message_row` supporting JWZ depth indentation and thread count badge.
pub fn render_message_row_threaded(
    palette: &TmailPalette,
    row: &MessageRow,
    density: MessageDensity,
    selected: bool,
    depth: u8,
    thread_badge: Option<(usize, bool)>,
) -> Div {
    render_message_row_with_multi(palette, row, density, selected, false, depth, thread_badge)
}

/// Optional rich decoration metadata for `render_message_row_with_decor`.
pub struct MessageRowDecor<'a> {
    pub starred: bool,
    pub tags: &'a [String],
    pub account_label: Option<&'a str>,
    pub account_color_idx: usize,
}

pub use mail_core::presentation::sender_avatar_initials;

/// Renders a local circular letter avatar sized in logical pixels.
pub fn render_sender_avatar(
    palette: &TmailPalette,
    name: &str,
    color_idx: usize,
    size_px: f32,
) -> Div {
    let font_px = (size_px * 0.42).max(10.0);
    div()
        .size(px(size_px))
        .flex_shrink_0()
        .rounded(palette.r_pill)
        .bg(palette.account_color(color_idx))
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(font_px))
        .text_color(palette.text_on_accent)
        .child(sender_avatar_initials(name))
}

/// Multi-selection aware variant of `render_message_row_threaded`.
pub fn render_message_row_with_multi(
    palette: &TmailPalette,
    row: &MessageRow,
    density: MessageDensity,
    selected: bool,
    multi_selected: bool,
    depth: u8,
    thread_badge: Option<(usize, bool)>,
) -> Div {
    render_message_row_with_decor(
        palette,
        row,
        density,
        selected,
        multi_selected,
        depth,
        thread_badge,
        None,
    )
}

/// Full specification-aligned message row supporting avatars, status icons, tags, and unified account badge.
#[allow(clippy::too_many_arguments)]
pub fn render_message_row_with_decor(
    palette: &TmailPalette,
    row: &MessageRow,
    density: MessageDensity,
    selected: bool,
    multi_selected: bool,
    depth: u8,
    thread_badge: Option<(usize, bool)>,
    decor: Option<MessageRowDecor<'_>>,
) -> Div {
    let height_px = f32::from(density.row_height_px());
    let bg = if selected {
        palette.selected
    } else if multi_selected {
        palette.accent_subtle
    } else {
        palette.list
    };
    let indent_px = 12.0 + f32::from(depth.min(4)) * 14.0;
    let starred = decor.as_ref().is_some_and(|d| d.starred);
    let tags = decor.as_ref().map(|d| d.tags).unwrap_or(&[]);
    let acct_label = decor.as_ref().and_then(|d| d.account_label);
    let acct_color_idx = decor.as_ref().map(|d| d.account_color_idx).unwrap_or(0);

    let sender_label = if depth > 0 {
        format!("↳ {}", row.sender_name)
    } else {
        row.sender_name.clone()
    };

    let mut status_icons = Vec::new();
    if row.phishing_warning {
        status_icons.push(lucide_icon(
            ICON_SHIELD_ALERT,
            px(12.0),
            palette.status_warning,
        ));
    }
    if row.has_attachments && status_icons.len() < 3 {
        status_icons.push(lucide_icon(ICON_PAPERCLIP, px(12.0), palette.text_tertiary));
    }
    if starred && status_icons.len() < 3 {
        status_icons.push(lucide_icon(ICON_STAR, px(12.0), palette.status_warning));
    }

    if density == MessageDensity::List {
        return div()
            .w_full()
            .h(px(height_px))
            .pl(px(indent_px))
            .pr(px(18.0))
            .bg(bg)
            .border_b_1()
            .border_color(if multi_selected {
                palette.accent
            } else {
                palette.border_subtle
            })
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .when(multi_selected, |d| {
                        d.child(
                            div()
                                .px(px(4.0))
                                .py(px(1.0))
                                .rounded(palette.r_sm)
                                .bg(palette.accent)
                                .text_size(px(9.5))
                                .text_color(palette.text_on_accent)
                                .child("✓"),
                        )
                    })
                    .when(row.unread, |d| {
                        d.child(div().size(px(6.0)).rounded(palette.r_pill).bg(palette.accent))
                    })
                    .child(
                        div()
                            .w(px(120.0))
                            .flex_shrink_0()
                            .truncate()
                            .text_size(px(12.0))
                            .text_color(palette.text_primary)
                            .child(sender_label),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(12.0))
                            .text_color(if row.phishing_warning {
                                palette.status_warning
                            } else {
                                palette.text_secondary
                            })
                            .child(row.subject.clone()),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .children(status_icons)
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(11.0))
                            .text_color(palette.text_tertiary)
                            .child(row.time_label.clone()),
                    ),
            );
    }

    let avatar_size = if density == MessageDensity::Comfortable {
        32.0
    } else {
        24.0
    };

    let header = div()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(6.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .min_w_0()
                .when(multi_selected, |d| {
                    d.child(
                        div()
                            .px(px(4.0))
                            .py(px(1.0))
                            .rounded(palette.r_sm)
                            .bg(palette.accent)
                            .text_size(px(9.5))
                            .text_color(palette.text_on_accent)
                            .child("✓"),
                    )
                })
                .when(row.unread, |d| {
                    d.child(div().size(px(6.0)).rounded(palette.r_pill).bg(palette.accent))
                })
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(palette.text_primary)
                        .truncate()
                        .child(sender_label),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(4.0))
                .children(status_icons)
                .when_some(thread_badge, |d, (count, collapsed)| {
                    d.child(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(palette.r_sm)
                            .bg(palette.accent_subtle)
                            .text_size(px(10.0))
                            .text_color(palette.accent)
                            .child(if collapsed {
                                format!("▶ {count}")
                            } else {
                                format!("▼ {count}")
                            }),
                    )
                })
                .child(
                    div()
                        .flex_shrink_0()
                        .text_size(px(11.0))
                        .text_color(palette.text_tertiary)
                        .child(row.time_label.clone()),
                ),
        );

    let mut content_col = div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .justify_center()
        .gap(px(2.0))
        .child(header)
        .child(
            div()
                .text_size(px(12.5))
                .text_color(if row.phishing_warning {
                    palette.status_warning
                } else {
                    palette.text_primary
                })
                .truncate()
                .child(row.subject.clone()),
        );

    if density == MessageDensity::Comfortable {
        content_col = content_col.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .children(tags.iter().take(2).map(|tag| {
                            div()
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(palette.r_sm)
                                .bg(palette.subtle_fill)
                                .text_size(px(10.0))
                                .text_color(palette.accent)
                                .child(tag.clone())
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(11.5))
                                .text_color(palette.text_secondary)
                                .child(row.preview.clone()),
                        ),
                )
                .when_some(acct_label, |d, label| {
                    d.child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(10.0))
                            .text_color(palette.text_tertiary)
                            .child(label.to_owned()),
                    )
                }),
        );
    }

    div()
        .w_full()
        .h(px(height_px))
        .pl(px(indent_px))
        .pr(px(18.0))
        .py(px(6.0))
        .bg(bg)
        .border_b_1()
        .border_color(if multi_selected {
            palette.accent
        } else {
            palette.border_subtle
        })
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(render_sender_avatar(
            palette,
            &row.sender_name,
            acct_color_idx,
            avatar_size,
        ))
        .child(content_col)
}

/// Renders the anti-phishing link inspection bubble at the bottom of the reader pane.
/// Uses `mail_security::url_guard` to strip `user:pass@`, left-truncate overlong hosts,
/// and enforce the strict `http`/`https`/`mailto` scheme allowlist.
pub fn render_link_hover_bubble(
    palette: &TmailPalette,
    lang: UiLanguage,
    target: &LinkHitTarget,
) -> Div {
    let insp = mail_security::url_guard::inspect_outbound_link(&target.href, &target.display_text);
    let risky = !insp.allowed
        || insp.had_userinfo_spoof
        || insp.text_host_mismatch
        || insp.is_homograph_spoof
        || insp.is_punycode
        || insp.is_raw_ip
        || target.text_host_mismatch
        || target.is_homograph_punycode;
    let tone = if !insp.allowed
        || insp.had_userinfo_spoof
        || insp.text_host_mismatch
        || insp.is_homograph_spoof
    {
        BadgeTone::Danger
    } else if risky {
        BadgeTone::Warning
    } else {
        BadgeTone::Info
    };
    let (bg, fg, border) = palette.badge_colors(tone);
    let label = if !insp.allowed {
        insp.safe_display_url
    } else if insp.had_userinfo_spoof {
        if lang.is_zh() {
            format!("已剥离用户信息伪装 -> {}（点击核验）", insp.safe_display_url)
        } else {
            format!(
                "USERINFO SPOOF STRIPPED -> {} (click to verify)",
                insp.safe_display_url
            )
        }
    } else if insp.is_homograph_spoof {
        if lang.is_zh() {
            format!("同形字域名伪造（Punycode）-> {}", insp.safe_display_url)
        } else {
            format!(
                "UTS #39/46 HOMOGRAPH SPOOF (Punycode) -> {}",
                insp.safe_display_url
            )
        }
    } else if insp.text_host_mismatch || target.text_host_mismatch {
        if lang.is_zh() {
            format!(
                "链接域名不匹配 -> {}（显示文本 `{}`）",
                insp.safe_display_url, target.display_text
            )
        } else {
            format!(
                "LINK MISMATCH -> {} (displayed `{}`)",
                insp.safe_display_url, target.display_text
            )
        }
    } else if insp.is_punycode || target.is_homograph_punycode {
        if lang.is_zh() {
            format!("Punycode 国际化域名警告 -> {}", insp.safe_display_url)
        } else {
            format!("PUNYCODE IDN WARNING -> {}", insp.safe_display_url)
        }
    } else if insp.is_raw_ip {
        if lang.is_zh() {
            format!("纯 IP 链接警告 -> {}", insp.safe_display_url)
        } else {
            format!("RAW IP LINK WARNING -> {}", insp.safe_display_url)
        }
    } else if lang.is_zh() {
        format!("真实目标链接 -> {}", insp.safe_display_url)
    } else {
        format!("True Link Target -> {}", insp.safe_display_url)
    };

    // Use an opaque `palette.raised` backing beneath the semantic tint so underlying
    // email/table text never bleeds through the floating hover bubble in any theme.
    div()
        .rounded(palette.r_md)
        .bg(palette.raised)
        .border_1()
        .border_color(border)
        .shadow_sm()
        .overflow_hidden()
        .child(
            div()
                .px(palette.sp(10.0))
                .py(palette.sp(6.0))
                .bg(bg)
                .text_size(palette.sp(12.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg)
                .child(label),
        )
}

/// Renders the standalone Phase 0 `--gallery` component showcase view.
pub fn render_component_gallery<V: 'static>(
    palette: &TmailPalette,
    lang: UiLanguage,
    density: MessageDensity,
    _window: &mut Window,
    _cx: &mut Context<V>,
) -> AnyElement {
    let seeds = seed_messages();
    let sample_bidi_att = &seeds[1].attachments[0];
    let sample_verified_att = &seeds[0].attachments[0];
    let sample_os_att = &seeds[0].attachments[1];
    let sample_link = LinkHitTarget {
        bounds: mail_core::ipc::NormalizedRect {
            x: 0.1,
            y: 0.2,
            width: 0.4,
            height: 0.05,
        },
        href: "https://paypa1.example.invalid/login".to_owned(),
        display_text: "https://www.paypal.com/verify".to_owned(),
        text_host_mismatch: true,
        is_homograph_punycode: false,
    };

    let section = |title: &str, body: Div| {
        div()
            .p(px(14.0))
            .rounded(palette.r_lg)
            .bg(palette.paper)
            .border_1()
            .border_color(palette.border_subtle)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(palette.text_primary)
                    .child(title.to_owned()),
            )
            .child(body)
    };

    div()
        .id("gallery-scroll")
        .overflow_y_scroll()
        .size_full()
        .p(px(20.0))
        .bg(palette.reader)
        .flex()
        .flex_col()
        .gap(px(14.0))
        .child(
            div()
                .text_size(px(16.0))
                .text_color(palette.text_primary)
                .child(tr(
                    lang,
                    "Tmail Phase 0 UI Component Gallery (ui_design_plan_v1.1)",
                    "Tmail UI 组件库预览（ui_design_plan_v1.1）",
                )),
        )
        .child(section(
            tr(
                lang,
                "1. Global Fail-Closed & Circuit-Breaker Banners",
                "1. 全局安全降级与单邮件熔断横幅",
            ),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(render_fail_closed_banner(
                    palette,
                    tr(
                        lang,
                        "Sandbox Fail-Closed Active",
                        "沙箱安全降级模式已启用",
                    ),
                    tr(
                        lang,
                        "HTML CPU tile rendering disabled because OS sandbox is unavailable; Stage 1 plain-text escape hatch enforced.",
                        "系统沙箱不可用，已禁用 HTML 瓦片渲染；强制回退至第一阶段安全纯文本视图。",
                    ),
                    BadgeTone::Warning,
                ))
                .child(render_fail_closed_banner(
                    palette,
                    tr(
                        lang,
                        "Per-Message Circuit Breaker Tripped (2 failures)",
                        "单邮件渲染熔断已触发（连续失败 2 次）",
                    ),
                    tr(
                        lang,
                        "Worker crashed twice rendering this email; locked to safe plain text.",
                        "渲染子进程处理此邮件时连续崩溃 2 次，已锁定为安全纯文本视图。",
                    ),
                    BadgeTone::Danger,
                )),
        ))
        .child(section(
            tr(
                lang,
                "2. Trust Strip & Honest AV Scan Badges",
                "2. 发件信任条与诚实杀毒扫描徽章",
            ),
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(render_trust_strip(
                    palette,
                    lang,
                    true,
                    true,
                    true,
                    false,
                    0,
                    false,
                    false,
                    Some(ScanState::EngineVerifiedNoDetection),
                ))
                .child(render_trust_strip(
                    palette,
                    lang,
                    true,
                    false,
                    false,
                    false,
                    3,
                    false,
                    false,
                    Some(ScanState::OsProtectionPresent),
                ))
                .child(render_trust_strip(
                    palette,
                    lang,
                    false,
                    false,
                    false,
                    true,
                    2,
                    false,
                    true,
                    Some(ScanState::Infected),
                )),
        ))
        .child(section(
            tr(
                lang,
                "3. Attachment Chips (Bidi Override Isolation + ScanState)",
                "3. 附件安全卡片（Bidi 字符反转隔离 + 扫描状态）",
            ),
            div()
                .flex()
                .flex_wrap()
                .gap(px(8.0))
                .child(render_attachment_chip(palette, lang, sample_verified_att))
                .child(render_attachment_chip(palette, lang, sample_os_att))
                .child(render_attachment_chip(palette, lang, sample_bidi_att))
                .child({
                    let (_, sample_zh_lbl) = scan_badge_display_localized(
                        lang,
                        ScanState::Unscanned,
                        None,
                        None,
                    );
                    let (bg, fg, bdr) = palette.badge_colors(BadgeTone::Neutral);
                    div()
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(palette.r_md)
                        .bg(bg)
                        .border_1()
                        .border_color(bdr)
                        .text_size(px(11.0))
                        .text_color(fg)
                        .child(sample_zh_lbl)
                }),
        ))
        .child(section(
            tr(
                lang,
                "4. Message List Density Showcase (Comfortable 84 / Compact 60 / List 34 px)",
                "4. 邮件列表密度展示（舒适 84 / 紧凑 60 / 列表 34 px）",
            ),
            div()
                .flex()
                .flex_col()
                .border_1()
                .border_color(palette.border_subtle)
                .child(render_message_row(palette, &seeds[0].row, density, true))
                .child(render_message_row(palette, &seeds[1].row, density, false)),
        ))
        .child(section(
            tr(
                lang,
                "5. Anti-Phishing Link Hover Bubble",
                "5. 反钓鱼真实链接悬停气泡",
            ),
            div()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(render_link_hover_bubble(palette, lang, &sample_link)),
        ))
        .child(section(
            tr(
                lang,
                "6. V2.1/V2.2 UI Primitives (Date Header, Markdown Bar & Offline OTP Chip)",
                "6. 日期分组头、Markdown 工具条与离线验证码芯片",
            ),
            {
                let (otp_bg, otp_fg, otp_bdr) = palette.badge_colors(BadgeTone::Info);
                let otp_sample = mail_core::presentation::extract_verification_code(
                    "Your verification code: 482-915",
                )
                .unwrap_or_else(|| "482915".to_owned());
                let md_labels = if lang.is_zh() {
                    ["加粗 B", "斜体 I", "代码", "> 引用", "- 列表", "链接"]
                } else {
                    ["B", "I", "Code", "> Quote", "- List", "Link"]
                };
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(palette.r_sm)
                            .bg(palette.chrome)
                            .text_size(px(11.0))
                            .text_color(palette.text_tertiary)
                            .child(tr(
                                lang,
                                "TODAY · DATE GROUP HEADER",
                                "今天 · 日期分组头",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(6.0))
                            .children(md_labels.map(|lbl| {
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(palette.r_sm)
                                    .bg(palette.subtle_fill)
                                    .border_1()
                                    .border_color(palette.border_subtle)
                                    .text_size(px(11.0))
                                    .text_color(palette.text_primary)
                                    .child(lbl)
                            }))
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(palette.r_pill)
                                    .bg(otp_bg)
                                    .border_1()
                                    .border_color(otp_bdr)
                                    .text_size(px(11.0))
                                    .text_color(otp_fg)
                                    .child(if lang.is_zh() {
                                        format!("验证码：{otp_sample} · 复制")
                                    } else {
                                        format!("OTP: {otp_sample} · Copy")
                                    }),
                            ),
                    )
            },
        ))
        .into_any_element()
}
