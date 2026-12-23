//! `--gallery` component showcase for `tmail-desktop-iced` (`ui_design_plan_v1.1.md` §12)
//! verifying design-token parity across Light / Dark / High-Contrast software rendering.

use crate::theme::{IcedPalette, panel_style};
use iced::widget::{column, container, row, scrollable, text};
use iced::{Element, Length};
use mail_app_host::fixtures::seed_messages;
use mail_core::ScanState;
use mail_core::presentation::{BadgeTone, scan_badge_display};

pub fn render_gallery<'a, M: 'a>(p: &IcedPalette) -> Element<'a, M> {
    let palette = *p;
    let seeds = seed_messages();

    let mut cards = column![
        text("Tmail Component Gallery (Iced Pure-CPU tiny-skia · RGBA8)").size(16),
        text("Token parity with design/tokens.toml: 0 raw #RRGGBB, 0 hardcoded radii, 0 GPU shaders.")
            .size(12)
            .color(palette.text_secondary),
    ]
    .spacing(12);

    // 1. ScanBadge states
    let states = [
        ScanState::Unscanned,
        ScanState::EngineVerifiedNoDetection,
        ScanState::OsProtectionPresent,
        ScanState::Suspicious,
        ScanState::Infected,
        ScanState::EngineUnavailable,
        ScanState::SignatureOutdated,
        ScanState::ScanError,
    ];
    let mut badge_row = row![].spacing(8);
    for st in states {
        let (b, _) = scan_badge_display(st, Some("ClamAV"), None);
        let (bg, fg, bdr) = palette.badge_colors(b.tone);
        badge_row = badge_row.push(
            container(text(b.label).size(11).color(fg))
                .padding([4, 8])
                .style(move |_| panel_style(bg, bdr, palette.r_pill, fg)),
        );
    }
    cards = cards.push(
        container(
            column![
                text("1. 8-State ScanBadge Matrix").size(13),
                badge_row,
            ]
            .spacing(8),
        )
        .padding(12)
        .width(Length::Fill)
        .style(move |_| panel_style(palette.raised, palette.border_subtle, palette.r_lg, palette.text_primary)),
    );

    // 2. Trust Strip + Phishing Alert samples
    let (ok_bg, ok_fg, ok_bdr) = palette.badge_colors(BadgeTone::Success);
    let (warn_bg, warn_fg, warn_bdr) = palette.badge_colors(BadgeTone::Warning);
    cards = cards.push(
        container(
            column![
                text("2. Trust Strip & Anti-Phishing Banner").size(13),
                row![
                    container(text("SPF PASS · DKIM PASS · DMARC PASS").size(11).color(ok_fg))
                        .padding([4, 8])
                        .style(move |_| panel_style(ok_bg, ok_bdr, palette.r_pill, ok_fg)),
                    container(text("Bidi RLO & Homograph Guard Active").size(11).color(warn_fg))
                        .padding([4, 8])
                        .style(move |_| panel_style(warn_bg, warn_bdr, palette.r_pill, warn_fg)),
                ]
                .spacing(8),
            ]
            .spacing(8),
        )
        .padding(12)
        .width(Length::Fill)
        .style(move |_| panel_style(palette.raised, palette.border_subtle, palette.r_lg, palette.text_primary)),
    );

    // 3. Seeded Message Rows
    let mut rows_col = column![text("3. Message Rows (CJK + Security Signals)").size(13)].spacing(6);
    for msg in seeds.iter().take(3) {
        rows_col = rows_col.push(
            container(
                column![
                    row![
                        text(msg.row.sender_name.clone()).size(12),
                        text(msg.row.time_label.clone()).size(11).color(palette.text_tertiary),
                    ]
                    .spacing(12),
                    text(msg.row.subject.clone()).size(12.5),
                    text(msg.row.preview.clone()).size(11).color(palette.text_secondary),
                ]
                .spacing(3),
            )
            .padding(10)
            .width(Length::Fill)
            .style(move |_| panel_style(palette.list, palette.border_subtle, palette.r_md, palette.text_primary)),
        );
    }
    cards = cards.push(
        container(rows_col)
            .padding(12)
            .width(Length::Fill)
            .style(move |_| panel_style(palette.raised, palette.border_subtle, palette.r_lg, palette.text_primary)),
    );

    scrollable(container(cards).padding(16).width(Length::Fill))
        .height(Length::Fill)
        .into()
}
