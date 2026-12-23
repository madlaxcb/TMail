//! Maps framework-agnostic tokens from `mail-core` (`design/tokens.toml`) into
//! Iced `Color`, `Theme`, and `Border` styles without raw hex literals or hardcoded radii.

use iced::widget::{button, container};
use iced::{Border, Color, Theme};
#[cfg(test)]
use mail_core::presentation::tokens::RADIUS_BASE_DEFAULT;
use mail_core::presentation::tokens::{
    ACCOUNT_PALETTE, DARK_THEME, FOLDER_PALETTE, HIGH_CONTRAST_THEME, LIGHT_THEME, RadiusScale,
    RgbColor, ThemeTokens,
};
use mail_core::presentation::{BadgeTone, FolderKind, PILL_RADIUS_PX};

pub fn rgb_to_color(c: RgbColor) -> Color {
    Color::from_rgb8(c.r, c.g, c.b)
}

pub fn rgb_alpha_to_color(c: RgbColor, alpha: f32) -> Color {
    Color::from_rgba8(c.r, c.g, c.b, alpha.clamp(0.0, 1.0))
}

#[derive(Clone, Copy)]
pub struct IcedPalette {
    pub is_dark: bool,
    pub is_high_contrast: bool,
    pub chrome: Color,
    pub sidebar: Color,
    pub list: Color,
    pub reader: Color,
    pub paper: Color,
    pub raised: Color,
    pub selected: Color,
    pub subtle_fill: Color,
    #[allow(dead_code)]
    pub hover_fill: Color,
    pub border_subtle: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_tertiary: Color,
    pub text_on_accent: Color,
    pub accent: Color,
    pub status_success: Color,
    pub status_warning: Color,
    pub status_danger: Color,
    #[allow(dead_code)]
    pub status_info: Color,
    pub r_sm: f32,
    pub r_md: f32,
    pub r_lg: f32,
    #[allow(dead_code)]
    pub r_xl: f32,
    pub r_pill: f32,
}

impl IcedPalette {
    pub fn from_config(is_dark: bool, is_high_contrast: bool, radius_base: f32) -> Self {
        let src: &ThemeTokens = if is_high_contrast {
            &HIGH_CONTRAST_THEME
        } else if is_dark {
            &DARK_THEME
        } else {
            &LIGHT_THEME
        };
        let r = RadiusScale::from_base(radius_base);
        let fill_ink = src.text.primary;
        Self {
            is_dark: is_dark || is_high_contrast,
            is_high_contrast,
            chrome: rgb_to_color(src.surface.chrome),
            sidebar: rgb_to_color(src.surface.sidebar),
            list: rgb_to_color(src.surface.list),
            reader: rgb_to_color(src.surface.reader),
            paper: rgb_to_color(src.surface.paper),
            raised: rgb_to_color(src.surface.raised),
            selected: rgb_to_color(src.fill.selected),
            subtle_fill: rgb_alpha_to_color(fill_ink, src.fill.subtle_alpha),
            hover_fill: rgb_alpha_to_color(fill_ink, src.fill.hover_alpha),
            border_subtle: rgb_to_color(src.border.subtle),
            text_primary: rgb_to_color(src.text.primary),
            text_secondary: rgb_to_color(src.text.secondary),
            text_tertiary: rgb_to_color(src.text.tertiary),
            text_on_accent: rgb_to_color(src.text.on_accent),
            accent: rgb_to_color(src.accent.default),
            status_success: rgb_to_color(src.status.success),
            status_warning: rgb_to_color(src.status.warning),
            status_danger: rgb_to_color(src.status.danger),
            status_info: rgb_to_color(src.status.info),
            r_sm: r.sm,
            r_md: r.md,
            r_lg: r.lg,
            r_xl: r.xl,
            r_pill: PILL_RADIUS_PX,
        }
    }

    #[cfg(test)]
    pub fn default_light() -> Self {
        Self::from_config(false, false, RADIUS_BASE_DEFAULT)
    }

    pub fn to_iced_theme(self) -> Theme {
        let name = if self.is_high_contrast {
            "Tmail High Contrast".to_owned()
        } else if self.is_dark {
            "Tmail Dark".to_owned()
        } else {
            "Tmail Light".to_owned()
        };
        Theme::custom(
            name,
            iced::theme::Palette {
                background: self.reader,
                text: self.text_primary,
                primary: self.accent,
                success: self.status_success,
                danger: self.status_danger,
            },
        )
    }

    pub fn account_color(&self, index: usize) -> Color {
        rgb_to_color(ACCOUNT_PALETTE[index % ACCOUNT_PALETTE.len()])
    }

    #[allow(dead_code)]
    pub fn folder_accent(&self, kind: FolderKind) -> Color {
        let idx = match kind {
            FolderKind::Inbox => 0,
            FolderKind::Starred => 1,
            FolderKind::Sent => 2,
            FolderKind::Archive => 3,
            FolderKind::Spam => 4,
            FolderKind::Trash => 5,
            FolderKind::Drafts | FolderKind::Custom => 6,
        };
        rgb_to_color(FOLDER_PALETTE[idx % FOLDER_PALETTE.len()].1)
    }

    pub fn badge_colors(&self, tone: BadgeTone) -> (Color, Color, Color) {
        let raw = if self.is_high_contrast {
            &HIGH_CONTRAST_THEME.status
        } else if self.is_dark {
            &DARK_THEME.status
        } else {
            &LIGHT_THEME.status
        };
        let fg_rgb = match tone {
            BadgeTone::Success => raw.success,
            BadgeTone::Neutral => raw.neutral,
            BadgeTone::Warning => raw.warning,
            BadgeTone::Danger => raw.danger,
            BadgeTone::Privacy => raw.privacy,
            BadgeTone::Info => raw.info,
        };
        let fg = rgb_to_color(fg_rgb);
        let bg = rgb_alpha_to_color(fg_rgb, if self.is_dark { 0.16 } else { 0.10 });
        let border = rgb_alpha_to_color(fg_rgb, if self.is_dark { 0.42 } else { 0.30 });
        (bg, fg, border)
    }
}

pub fn panel_style(bg: Color, border: Color, radius: f32, fg: Color) -> container::Style {
    container::Style {
        background: Some(bg.into()),
        text_color: Some(fg),
        border: Border {
            color: border,
            width: 1.0,
            radius: radius.into(),
        },
        ..Default::default()
    }
}

pub fn btn_style(bg: Color, fg: Color, border: Color, radius: f32) -> button::Style {
    button::Style {
        background: Some(bg.into()),
        text_color: fg,
        border: Border {
            color: border,
            width: 1.0,
            radius: radius.into(),
        },
        ..Default::default()
    }
}
