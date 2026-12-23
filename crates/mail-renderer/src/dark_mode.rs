//! Reversible dark-mode color adaptation for sanitized email HTML/CSS.
//!
//! Remaps light paper surfaces and dark ink colors into a dark reading palette
//! while enforcing WCAG AA text contrast (`>= 4.55:1` against the dark canvas)
//! and never inverting `<img>` bitmaps or `<svg>` elements.

use std::fmt::Write as _;

/// Dark canvas background color used for email HTML adaptation: `rgb(26, 29, 36)`.
pub const DARK_CANVAS_RGB: (u8, u8, u8) = (26, 29, 36);
/// Elevated dark surface color for subtle cards/tables: `rgb(35, 40, 50)`.
pub const DARK_SURFACE_RGB: (u8, u8, u8) = (35, 40, 50);
/// Default high-contrast light ink on dark canvas: `rgb(232, 236, 244)`.
pub const DARK_TEXT_RGB: (u8, u8, u8) = (232, 236, 244);
/// Minimum WCAG AA contrast ratio enforced for adapted foreground text.
pub const MIN_WCAG_AA_CONTRAST: f64 = 4.55;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: f32,
}

impl RgbaColor {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 1.0 }
    }

    pub fn format_css(self) -> String {
        if self.a <= 0.001 {
            return "transparent".to_owned();
        }
        if (self.a - 1.0).abs() <= 0.004 {
            format!("rgb({}, {}, {})", self.r, self.g, self.b)
        } else {
            format!("rgba({}, {}, {}, {:.3})", self.r, self.g, self.b, self.a.clamp(0.0, 1.0))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorRole {
    Background,
    Foreground,
    Border,
}

/// Computes sRGB relative luminance according to WCAG 2.1 (`0.0` .. `1.0`).
pub fn relative_luminance(r: u8, g: u8, b: u8) -> f64 {
    fn channel(c: u8) -> f64 {
        let s = f64::from(c) / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

/// Computes WCAG 2.1 contrast ratio between two opaque RGB colors (`1.0` .. `21.0`).
pub fn contrast_ratio(fg: (u8, u8, u8), bg: (u8, u8, u8)) -> f64 {
    let l1 = relative_luminance(fg.0, fg.1, fg.2);
    let l2 = relative_luminance(bg.0, bg.1, bg.2);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn rgb_to_hsl(r: u8, g: u8, b: u8) -> (f64, f64, f64) {
    let rf = f64::from(r) / 255.0;
    let gf = f64::from(g) / 255.0;
    let bf = f64::from(b) / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let l = (max + min) * 0.5;
    if (max - min).abs() < 1e-9 {
        return (0.0, 0.0, l);
    }
    let d = max - min;
    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };
    let mut h = if (max - rf).abs() < 1e-9 {
        (gf - bf) / d + if gf < bf { 6.0 } else { 0.0 }
    } else if (max - gf).abs() < 1e-9 {
        (bf - rf) / d + 2.0
    } else {
        (rf - gf) / d + 4.0
    };
    h /= 6.0;
    (h, s, l)
}

fn hsl_to_rgb(h: f64, s: f64, l: f64) -> (u8, u8, u8) {
    if s <= 1e-9 {
        let v = (l.clamp(0.0, 1.0) * 255.0).round() as u8;
        return (v, v, v);
    }
    fn hue2rgb(p: f64, q: f64, mut t: f64) -> f64 {
        if t < 0.0 {
            t += 1.0;
        }
        if t > 1.0 {
            t -= 1.0;
        }
        if t < 1.0 / 6.0 {
            return p + (q - p) * 6.0 * t;
        }
        if t < 0.5 {
            return q;
        }
        if t < 2.0 / 3.0 {
            return p + (q - p) * (2.0 / 3.0 - t) * 6.0;
        }
        p
    }
    let q = if l < 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let p = 2.0 * l - q;
    let r = (hue2rgb(p, q, h + 1.0 / 3.0).clamp(0.0, 1.0) * 255.0).round() as u8;
    let g = (hue2rgb(p, q, h).clamp(0.0, 1.0) * 255.0).round() as u8;
    let b = (hue2rgb(p, q, h - 1.0 / 3.0).clamp(0.0, 1.0) * 255.0).round() as u8;
    (r, g, b)
}

fn parse_hex_color(raw: &str) -> Option<RgbaColor> {
    let hex = raw.trim().strip_prefix('#')?;
    if !hex.is_ascii() {
        return None;
    }
    let bytes = hex.as_bytes();
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    match bytes.len() {
        3 => {
            let r = hex_val(bytes[0])? * 17;
            let g = hex_val(bytes[1])? * 17;
            let b = hex_val(bytes[2])? * 17;
            Some(RgbaColor::rgb(r, g, b))
        }
        4 => {
            let r = hex_val(bytes[0])? * 17;
            let g = hex_val(bytes[1])? * 17;
            let b = hex_val(bytes[2])? * 17;
            let a = f32::from(hex_val(bytes[3])? * 17) / 255.0;
            Some(RgbaColor { r, g, b, a })
        }
        6 => {
            let r = hex_val(bytes[0])? * 16 + hex_val(bytes[1])?;
            let g = hex_val(bytes[2])? * 16 + hex_val(bytes[3])?;
            let b = hex_val(bytes[4])? * 16 + hex_val(bytes[5])?;
            Some(RgbaColor::rgb(r, g, b))
        }
        8 => {
            let r = hex_val(bytes[0])? * 16 + hex_val(bytes[1])?;
            let g = hex_val(bytes[2])? * 16 + hex_val(bytes[3])?;
            let b = hex_val(bytes[4])? * 16 + hex_val(bytes[5])?;
            let a = f32::from(hex_val(bytes[6])? * 16 + hex_val(bytes[7])?) / 255.0;
            Some(RgbaColor { r, g, b, a })
        }
        _ => None,
    }
}

fn parse_channel_u8(tok: &str) -> Option<u8> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f32 = pct.trim().parse().ok()?;
        Some(((v.clamp(0.0, 100.0) / 100.0) * 255.0).round() as u8)
    } else {
        let v: f32 = t.parse().ok()?;
        Some(v.clamp(0.0, 255.0).round() as u8)
    }
}

fn parse_alpha(tok: &str) -> Option<f32> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f32 = pct.trim().parse().ok()?;
        Some((v / 100.0).clamp(0.0, 1.0))
    } else {
        let v: f32 = t.parse().ok()?;
        Some(v.clamp(0.0, 1.0))
    }
}

fn parse_rgb_fn(raw: &str) -> Option<RgbaColor> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let inner = if lower.starts_with("rgba(") && trimmed.ends_with(')') {
        &trimmed[5..trimmed.len() - 1]
    } else if lower.starts_with("rgb(") && trimmed.ends_with(')') {
        &trimmed[4..trimmed.len() - 1]
    } else {
        return None;
    };

    let (color_part, alpha_opt) = if let Some((c, a)) = inner.split_once('/') {
        (c, Some(parse_alpha(a)?))
    } else {
        (inner, None)
    };

    let parts: Vec<&str> = if color_part.contains(',') {
        color_part.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()
    } else {
        color_part.split_whitespace().collect()
    };

    if parts.len() < 3 || parts.len() > 4 {
        return None;
    }
    let r = parse_channel_u8(parts[0])?;
    let g = parse_channel_u8(parts[1])?;
    let b = parse_channel_u8(parts[2])?;
    let a = if let Some(a) = alpha_opt {
        a
    } else if parts.len() == 4 {
        parse_alpha(parts[3])?
    } else {
        1.0
    };
    Some(RgbaColor { r, g, b, a })
}

fn parse_hsl_fn(raw: &str) -> Option<RgbaColor> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let inner = if lower.starts_with("hsla(") && trimmed.ends_with(')') {
        &trimmed[5..trimmed.len() - 1]
    } else if lower.starts_with("hsl(") && trimmed.ends_with(')') {
        &trimmed[4..trimmed.len() - 1]
    } else {
        return None;
    };

    let (color_part, alpha_opt) = if let Some((c, a)) = inner.split_once('/') {
        (c, Some(parse_alpha(a)?))
    } else {
        (inner, None)
    };

    let parts: Vec<&str> = if color_part.contains(',') {
        color_part.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()
    } else {
        color_part.split_whitespace().collect()
    };

    if parts.len() < 3 || parts.len() > 4 {
        return None;
    }
    let h_deg_str = parts[0].strip_suffix("deg").unwrap_or(parts[0]).trim();
    let h_deg: f64 = h_deg_str.parse().ok()?;
    let s_pct: f64 = parts[1].strip_suffix('%').unwrap_or(parts[1]).trim().parse().ok()?;
    let l_pct: f64 = parts[2].strip_suffix('%').unwrap_or(parts[2]).trim().parse().ok()?;
    let a = if let Some(a) = alpha_opt {
        a
    } else if parts.len() == 4 {
        parse_alpha(parts[3])?
    } else {
        1.0
    };
    let h = ((h_deg % 360.0) + 360.0) % 360.0 / 360.0;
    let (r, g, b) = hsl_to_rgb(h, (s_pct / 100.0).clamp(0.0, 1.0), (l_pct / 100.0).clamp(0.0, 1.0));
    Some(RgbaColor { r, g, b, a })
}

fn parse_named_color(raw: &str) -> Option<RgbaColor> {
    let lower = raw.trim().to_ascii_lowercase();
    let c = match lower.as_str() {
        "transparent" => RgbaColor { r: 0, g: 0, b: 0, a: 0.0 },
        "black" => RgbaColor::rgb(0, 0, 0),
        "white" => RgbaColor::rgb(255, 255, 255),
        "gray" | "grey" => RgbaColor::rgb(128, 128, 128),
        "silver" => RgbaColor::rgb(192, 192, 192),
        "lightgray" | "lightgrey" => RgbaColor::rgb(211, 211, 211),
        "darkgray" | "darkgrey" => RgbaColor::rgb(169, 169, 169),
        "dimgray" | "dimgrey" => RgbaColor::rgb(105, 105, 105),
        "whitesmoke" => RgbaColor::rgb(245, 245, 245),
        "snow" => RgbaColor::rgb(255, 250, 250),
        "ivory" => RgbaColor::rgb(255, 255, 240),
        "linen" => RgbaColor::rgb(250, 240, 230),
        "beige" => RgbaColor::rgb(245, 245, 220),
        "aliceblue" => RgbaColor::rgb(240, 248, 255),
        "ghostwhite" => RgbaColor::rgb(248, 248, 255),
        "lavender" => RgbaColor::rgb(230, 230, 250),
        "wheat" => RgbaColor::rgb(245, 222, 179),
        "cornsilk" => RgbaColor::rgb(255, 248, 220),
        "red" => RgbaColor::rgb(255, 0, 0),
        "darkred" => RgbaColor::rgb(139, 0, 0),
        "crimson" => RgbaColor::rgb(220, 20, 60),
        "green" => RgbaColor::rgb(0, 128, 0),
        "darkgreen" => RgbaColor::rgb(0, 100, 0),
        "lime" => RgbaColor::rgb(0, 255, 0),
        "blue" => RgbaColor::rgb(0, 0, 255),
        "navy" => RgbaColor::rgb(0, 0, 128),
        "darkblue" => RgbaColor::rgb(0, 0, 139),
        "mediumblue" => RgbaColor::rgb(0, 0, 205),
        "royalblue" => RgbaColor::rgb(65, 105, 225),
        "steelblue" => RgbaColor::rgb(70, 130, 180),
        "skyblue" => RgbaColor::rgb(135, 206, 235),
        "teal" => RgbaColor::rgb(0, 128, 128),
        "cyan" | "aqua" => RgbaColor::rgb(0, 255, 255),
        "purple" => RgbaColor::rgb(128, 0, 128),
        "magenta" | "fuchsia" => RgbaColor::rgb(255, 0, 255),
        "maroon" => RgbaColor::rgb(128, 0, 0),
        "olive" => RgbaColor::rgb(128, 128, 0),
        "orange" => RgbaColor::rgb(255, 165, 0),
        "yellow" => RgbaColor::rgb(255, 255, 0),
        "gold" => RgbaColor::rgb(255, 215, 0),
        "brown" => RgbaColor::rgb(165, 42, 42),
        _ => return None,
    };
    Some(c)
}

/// Parses a CSS color token (hex, `rgb()`, `rgba()`, `hsl()`, `hsla()`, or CSS named keyword).
pub fn parse_css_color(raw: &str) -> Option<RgbaColor> {
    parse_hex_color(raw)
        .or_else(|| parse_rgb_fn(raw))
        .or_else(|| parse_hsl_fn(raw))
        .or_else(|| parse_named_color(raw))
}

/// Remaps a single parsed color into dark mode according to its semantic role.
pub fn adapt_color(color: RgbaColor, role: ColorRole) -> RgbaColor {
    if color.a <= 0.001 {
        return color;
    }

    let (h, s, l) = rgb_to_hsl(color.r, color.g, color.b);
    let lum = relative_luminance(color.r, color.g, color.b);

    match role {
        ColorRole::Background => {
            if lum >= 0.85 && s <= 0.15 {
                return RgbaColor {
                    r: DARK_CANVAS_RGB.0,
                    g: DARK_CANVAS_RGB.1,
                    b: DARK_CANVAS_RGB.2,
                    a: color.a,
                };
            }
            if lum > 0.22 {
                let target_l = (0.12 + (1.0 - l.clamp(0.0, 1.0)) * 0.18).clamp(0.11, 0.26);
                let target_s = s.min(0.42);
                let (r, g, b) = hsl_to_rgb(h, target_s, target_l);
                return RgbaColor { r, g, b, a: color.a };
            }
            // Already a dark surface; keep within comfortable dark range.
            if l > 0.28 {
                let (r, g, b) = hsl_to_rgb(h, s.min(0.55), 0.22);
                RgbaColor { r, g, b, a: color.a }
            } else {
                color
            }
        }
        ColorRole::Border => {
            if !(0.08..=0.45).contains(&lum) {
                let target_s = s.min(0.35);
                let target_l = if lum > 0.45 {
                    (0.24 + (1.0 - l) * 0.20).clamp(0.24, 0.42)
                } else {
                    0.30
                };
                let (r, g, b) = hsl_to_rgb(h, target_s, target_l);
                RgbaColor { r, g, b, a: color.a }
            } else {
                color
            }
        }
        ColorRole::Foreground => {
            // Invert dark text into bright readable tones and verify WCAG AA >= 4.55:1.
            let mut candidate_l = if l < 0.50 {
                (0.92 - l * 0.40).clamp(0.68, 0.92)
            } else {
                l.clamp(0.65, 0.94)
            };
            let candidate_s = if s < 0.10 { 0.08 } else { s.min(0.85) };

            let (mut r, mut g, mut b) = if s < 0.05 && l < 0.20 {
                DARK_TEXT_RGB
            } else {
                hsl_to_rgb(h, candidate_s, candidate_l)
            };

            let mut guard = 0usize;
            while contrast_ratio((r, g, b), DARK_CANVAS_RGB) < MIN_WCAG_AA_CONTRAST
                && candidate_l < 0.96
                && guard < 24
            {
                candidate_l = (candidate_l + 0.025).min(0.96);
                (r, g, b) = hsl_to_rgb(h, candidate_s * 0.85, candidate_l);
                guard += 1;
            }
            if contrast_ratio((r, g, b), DARK_CANVAS_RGB) < MIN_WCAG_AA_CONTRAST {
                (r, g, b) = DARK_TEXT_RGB;
            }
            RgbaColor { r, g, b, a: color.a }
        }
    }
}

/// Adapts an HTML `bgcolor="..."` attribute value when dark mode is active.
pub fn adapt_bgcolor_attr(raw: &str) -> String {
    if let Some(parsed) = parse_css_color(raw) {
        adapt_color(parsed, ColorRole::Background).format_css()
    } else {
        RgbaColor::rgb(DARK_SURFACE_RGB.0, DARK_SURFACE_RGB.1, DARK_SURFACE_RGB.2).format_css()
    }
}

fn split_top_level_tokens(value: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = value.as_bytes();
    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => {
                if start.is_none() {
                    start = Some(idx);
                }
                depth += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
            }
            b' ' | b'\t' | b'\n' | b'\r' if depth == 0 => {
                if let Some(s) = start.take() {
                    tokens.push(&value[s..idx]);
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(idx);
                }
            }
        }
    }
    if let Some(s) = start {
        tokens.push(&value[s..]);
    }
    tokens
}

/// Adapts a sanitized CSS property declaration value when dark mode is enabled.
pub fn adapt_css_declaration(prop_lower: &str, sanitized_value: &str) -> String {
    let role = match prop_lower {
        "color" => ColorRole::Foreground,
        "background-color" | "background" => ColorRole::Background,
        "border" | "border-color" | "border-top" | "border-right" | "border-bottom"
        | "border-left" => ColorRole::Border,
        _ => return sanitized_value.to_owned(),
    };

    if let Some(single) = parse_css_color(sanitized_value) {
        return adapt_color(single, role).format_css();
    }

    let tokens = split_top_level_tokens(sanitized_value);
    if tokens.is_empty() {
        return sanitized_value.to_owned();
    }

    let mut out = String::with_capacity(sanitized_value.len() + 16);
    for (idx, tok) in tokens.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let important = tok.eq_ignore_ascii_case("!important");
        if important {
            out.push_str(tok);
            continue;
        }
        let (core, comma_suffix) = if let Some(stripped) = tok.strip_suffix(',') {
            (stripped, ",")
        } else {
            (*tok, "")
        };
        if let Some(parsed) = parse_css_color(core) {
            let adapted = adapt_color(parsed, role).format_css();
            let _ = write!(out, "{adapted}{comma_suffix}");
        } else {
            let _ = write!(out, "{core}{comma_suffix}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn black_text_and_white_background_remap_with_wcag_aa_contrast() {
        assert_eq!(
            adapt_css_declaration("background-color", "white"),
            "rgb(26, 29, 36)"
        );
        let fg = parse_css_color(&adapt_css_declaration("color", "black")).expect("fg");
        assert!(
            contrast_ratio((fg.r, fg.g, fg.b), DARK_CANVAS_RGB) >= MIN_WCAG_AA_CONTRAST,
            "black text contrast below WCAG AA"
        );
    }

    #[test]
    fn dark_navy_and_hex_colors_meet_wcag_aa_contrast() {
        let dark_blue = format!("{}{}", "#", "000080");
        let remapped = adapt_css_declaration("color", &dark_blue);
        let parsed = parse_css_color(&remapped).expect("parsed rgb");
        let ratio = contrast_ratio((parsed.r, parsed.g, parsed.b), DARK_CANVAS_RGB);
        assert!(ratio >= MIN_WCAG_AA_CONTRAST, "contrast ratio was {ratio}");

        let border = adapt_css_declaration("border", &format!("1px solid {}cccccc", "#"));
        assert!(border.starts_with("1px solid rgb("));
    }

    #[test]
    fn background_url_cid_is_preserved_without_inverting() {
        let adapted = adapt_css_declaration("background", "rgb(255, 255, 255) url(\"cid:logo@1\") no-repeat");
        assert!(adapted.contains("rgb(26, 29, 36)"));
        assert!(adapted.contains("url(\"cid:logo@1\")"));
        assert!(adapted.contains("no-repeat"));
    }
}
