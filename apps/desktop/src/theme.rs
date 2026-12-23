//! Maps framework-agnostic tokens from `mail-core` (`design/tokens.toml`) into
//! GPUI `Hsla` colors and `gpui-component` global themes without hex literals.

use gpui::{App, Hsla, Pixels, Rgba, px};
use gpui_component::{Theme, ThemeMode};
use mail_core::presentation::tokens::{
    ACCOUNT_PALETTE, DARK_THEME, FOLDER_PALETTE, HIGH_CONTRAST_THEME, LIGHT_THEME,
    RADIUS_BASE_DEFAULT, RadiusScale, RgbColor, ThemeTokens,
};
use mail_core::presentation::{BadgeTone, FolderKind, PILL_RADIUS_PX};

/// Converts a `mail-core` `RgbColor` token into GPUI `Hsla`.
pub fn rgb_to_hsla(c: RgbColor) -> Hsla {
    Rgba {
        r: f32::from(c.r) / 255.0,
        g: f32::from(c.g) / 255.0,
        b: f32::from(c.b) / 255.0,
        a: 1.0,
    }
    .into()
}

/// Converts a `mail-core` `RgbColor` + alpha (`0.0..=1.0`) into GPUI `Hsla`.
pub fn rgb_alpha_to_hsla(c: RgbColor, alpha: f32) -> Hsla {
    Rgba {
        r: f32::from(c.r) / 255.0,
        g: f32::from(c.g) / 255.0,
        b: f32::from(c.b) / 255.0,
        a: alpha.clamp(0.0, 1.0),
    }
    .into()
}

/// Resolved GPUI semantic palette derived directly from `mail-core` tokens.
#[derive(Clone, Copy)]
pub struct TmailPalette {
    pub is_dark: bool,
    pub is_high_contrast: bool,
    pub chrome: Hsla,
    pub sidebar: Hsla,
    pub list: Hsla,
    pub reader: Hsla,
    pub paper: Hsla,
    pub raised: Hsla,
    pub selected: Hsla,
    pub subtle_fill: Hsla,
    pub hover_fill: Hsla,
    pub border_subtle: Hsla,
    pub border_strong: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_tertiary: Hsla,
    pub text_on_accent: Hsla,
    pub accent: Hsla,
    pub accent_hover: Hsla,
    pub accent_subtle: Hsla,
    pub status_success: Hsla,
    pub status_warning: Hsla,
    pub status_danger: Hsla,
    pub status_info: Hsla,
    pub r_sm: Pixels,
    pub r_md: Pixels,
    pub r_lg: Pixels,
    pub r_xl: Pixels,
    pub r_pill: Pixels,
    pub ui_scale: f32,
}

impl TmailPalette {
    /// Selects and converts the compile-time token table for light or dark mode.
    #[allow(dead_code)]
    pub fn from_dark(is_dark: bool) -> Self {
        Self::from_options(is_dark, RADIUS_BASE_DEFAULT)
    }

    /// Selects and converts tokens with a configurable `radius.base` (`0 / 5 / 10 / 15`).
    #[allow(dead_code)]
    pub fn from_options(is_dark: bool, radius_base: f32) -> Self {
        Self::from_config(is_dark, false, radius_base)
    }

    /// Selects and converts tokens across Light, Dark, and High-Contrast (`AAA`) modes.
    #[allow(dead_code)]
    pub fn from_config(is_dark: bool, high_contrast: bool, radius_base: f32) -> Self {
        Self::from_config_scaled(is_dark, high_contrast, radius_base, 100)
    }

    /// Selects and converts tokens with an explicit UI zoom percentage (`90..=150`).
    pub fn from_config_scaled(
        is_dark: bool,
        high_contrast: bool,
        radius_base: f32,
        ui_zoom_percent: u16,
    ) -> Self {
        let src: &ThemeTokens = if high_contrast {
            &HIGH_CONTRAST_THEME
        } else if is_dark {
            &DARK_THEME
        } else {
            &LIGHT_THEME
        };
        let r = RadiusScale::from_base(radius_base);
        let ui_scale = f32::from(ui_zoom_percent.clamp(90, 150)) / 100.0;
        let fill_ink = src.text.primary;
        Self {
            is_dark: is_dark || high_contrast,
            is_high_contrast: high_contrast,
            chrome: rgb_to_hsla(src.surface.chrome),
            sidebar: rgb_to_hsla(src.surface.sidebar),
            list: rgb_to_hsla(src.surface.list),
            reader: rgb_to_hsla(src.surface.reader),
            paper: rgb_to_hsla(src.surface.paper),
            raised: rgb_to_hsla(src.surface.raised),
            selected: rgb_to_hsla(src.fill.selected),
            subtle_fill: rgb_alpha_to_hsla(fill_ink, src.fill.subtle_alpha),
            hover_fill: rgb_alpha_to_hsla(fill_ink, src.fill.hover_alpha),
            border_subtle: rgb_to_hsla(src.border.subtle),
            border_strong: rgb_to_hsla(src.border.strong),
            text_primary: rgb_to_hsla(src.text.primary),
            text_secondary: rgb_to_hsla(src.text.secondary),
            text_tertiary: rgb_to_hsla(src.text.tertiary),
            text_on_accent: rgb_to_hsla(src.text.on_accent),
            accent: rgb_to_hsla(src.accent.default),
            accent_hover: rgb_to_hsla(src.accent.hover),
            accent_subtle: rgb_to_hsla(src.accent.subtle),
            status_success: rgb_to_hsla(src.status.success),
            status_warning: rgb_to_hsla(src.status.warning),
            status_danger: rgb_to_hsla(src.status.danger),
            status_info: rgb_to_hsla(src.status.info),
            r_sm: px(r.sm * ui_scale),
            r_md: px(r.md * ui_scale),
            r_lg: px(r.lg * ui_scale),
            r_xl: px(r.xl * ui_scale),
            r_pill: px(PILL_RADIUS_PX),
            ui_scale,
        }
    }

    /// Scales a logical UI dimension by the configured `ui_zoom_percent`.
    pub fn sp(&self, logical_px: f32) -> Pixels {
        px(logical_px * self.ui_scale)
    }

    /// Returns `(background, foreground, border)` colors matching `BadgeTone`.
    pub fn badge_colors(&self, tone: BadgeTone) -> (Hsla, Hsla, Hsla) {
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
        let fg = rgb_to_hsla(fg_rgb);
        let bg = rgb_alpha_to_hsla(fg_rgb, if self.is_dark { 0.16 } else { 0.10 });
        let border = rgb_alpha_to_hsla(fg_rgb, if self.is_dark { 0.42 } else { 0.30 });
        (bg, fg, border)
    }

    /// Returns an account swatch from `ACCOUNT_PALETTE`.
    pub fn account_color(&self, index: usize) -> Hsla {
        rgb_to_hsla(ACCOUNT_PALETTE[index % ACCOUNT_PALETTE.len()])
    }

    /// Returns folder icon accent from `FOLDER_PALETTE`.
    pub fn folder_color(&self, kind: FolderKind) -> Hsla {
        let idx = match kind {
            FolderKind::Inbox => 0,
            FolderKind::Starred => 1,
            FolderKind::Sent => 2,
            FolderKind::Archive => 3,
            FolderKind::Spam => 4,
            FolderKind::Trash => 5,
            FolderKind::Drafts | FolderKind::Custom => 6,
        };
        rgb_to_hsla(FOLDER_PALETTE[idx % FOLDER_PALETTE.len()].1)
    }
}

/// Applies `TmailPalette` + `RadiusScale` onto `gpui-component`'s global `Theme`.
#[allow(dead_code)]
pub fn apply_theme(is_dark: bool, cx: &mut App) {
    apply_theme_with_radius(is_dark, RADIUS_BASE_DEFAULT, cx);
}

/// Applies `TmailPalette` + custom `radius_base` onto `gpui-component`'s global `Theme`.
#[allow(dead_code)]
pub fn apply_theme_with_radius(is_dark: bool, radius_base: f32, cx: &mut App) {
    apply_theme_config(is_dark, false, radius_base, cx);
}

/// Applies Light / Dark / High-Contrast `TmailPalette` + `radius_base` globally.
pub fn apply_theme_config(is_dark: bool, high_contrast: bool, radius_base: f32, cx: &mut App) {
    apply_theme_config_scaled(is_dark, high_contrast, radius_base, 100, None, cx);
}

/// Applies Light / Dark / High-Contrast `TmailPalette` + `radius_base` + UI zoom scale globally.
pub fn apply_theme_config_scaled(
    is_dark: bool,
    high_contrast: bool,
    radius_base: f32,
    ui_zoom_percent: u16,
    window: Option<&mut gpui::Window>,
    cx: &mut App,
) {
    let mode = if is_dark || high_contrast {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    Theme::change(mode, None, cx);

    let p = TmailPalette::from_config_scaled(is_dark, high_contrast, radius_base, ui_zoom_percent);
    let r = RadiusScale::from_base(radius_base);
    if let Some(win) = window {
        win.set_rem_size(px(16.0 * p.ui_scale));
    }

    // Apply project token overrides in a separate `Theme::update` per gpui-component docs.
    Theme::update(cx, |theme| {
        theme.radius = px(radius_base * p.ui_scale);
        theme.radius_lg = px(r.lg * p.ui_scale);
        theme.font_size = px(13.0 * p.ui_scale);
        theme.colors.background = p.reader;
        theme.colors.foreground = p.text_primary;
        theme.colors.muted = p.subtle_fill;
        theme.colors.muted_foreground = p.text_secondary;
        theme.colors.border = p.border_subtle;
        theme.colors.input = p.border_strong;
        theme.colors.caret = p.accent;
        theme.colors.ring = p.accent;
        theme.colors.selection = p.selected;
        theme.colors.drag_border = p.accent;
        theme.colors.secondary = p.subtle_fill;
        theme.colors.secondary_hover = p.hover_fill;
        theme.colors.secondary_foreground = p.text_primary;
        theme.colors.title_bar = p.chrome;
        theme.colors.title_bar_border = p.border_subtle;
        theme.colors.sidebar = p.sidebar;
        theme.colors.sidebar_border = p.border_subtle;
        theme.colors.sidebar_foreground = p.text_primary;
        theme.colors.list = p.list;
        theme.colors.list_hover = p.hover_fill;
        theme.colors.list_active = p.selected;
        theme.colors.list_active_border = p.accent;
        theme.colors.accent = p.accent_subtle;
        theme.colors.accent_foreground = p.accent;
        theme.colors.primary = p.accent;
        theme.colors.primary_hover = p.accent_hover;
        theme.colors.primary_foreground = p.text_on_accent;
        theme.colors.popover = p.raised;
        theme.colors.popover_foreground = p.text_primary;
        theme.colors.success = p.status_success;
        theme.colors.warning = p.status_warning;
        theme.colors.danger = p.status_danger;
        theme.colors.info = p.status_info;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palettes_construct_distinct_light_and_dark_themes() {
        let light = TmailPalette::from_dark(false);
        let dark = TmailPalette::from_dark(true);
        let hc = TmailPalette::from_config(false, true, 10.0);
        assert_ne!(light.reader, dark.reader);
        assert_ne!(light.text_primary, dark.text_primary);
        assert_ne!(hc.reader, light.reader);
        assert!(hc.is_high_contrast);
        let (sb, sf, _) = light.badge_colors(BadgeTone::Success);
        let (nb, nf, _) = light.badge_colors(BadgeTone::Neutral);
        assert_ne!(sb, nb);
        assert_ne!(sf, nf);
    }
}
