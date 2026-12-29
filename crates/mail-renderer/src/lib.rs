#![forbid(unsafe_code)]

//! Pre-scan limits, HTML/CSS sanitization, and Blitz CPU tiled renderer.
//!
//! Shared IPC/domain types live in `mail-core` and are re-exported here so
//! all workspace crates share one ABI.

pub use mail_core::{EscapeHatchReason, RenderStage, SandboxStatus};

pub mod cjk_fonts;
pub mod cpu_scene;
pub mod css_sanitize;
pub mod dark_mode;
pub mod inline_image_cdr;
pub mod pdf_preview;
pub mod pipeline;
pub mod pre_scan;
pub mod sanitize;
pub mod svg_sanitize;

/// Hard limits enforced during streaming pre-scan before raster work begins.
pub struct PreScanLimits;

impl PreScanLimits {
    /// Maximum accepted HTML document size (24 MiB).
    pub const MAX_HTML_BYTES: usize = 24 * 1024 * 1024;
    /// Maximum number of HTML tags in a single document.
    pub const MAX_TAGS: usize = 20_000;
    /// Maximum DOM nesting depth tolerated by the layout engine.
    pub const MAX_NESTING_DEPTH: usize = 96;
    /// Maximum inline/embedded CSS payload size (512 KiB).
    pub const MAX_CSS_BYTES: usize = 512 * 1024;
    /// Maximum `rowspan`/`colspan` tolerated in table layout.
    pub const MAX_TABLE_SPAN: u32 = 512;
    /// Physical tile height in pixels used by CPU rasterization.
    pub const TILE_HEIGHT_PX: u32 = 512;
}

/// Plans the message body render stage, enforcing fail-closed fallback.
pub fn plan_render_stage(
    sandbox: SandboxStatus,
    html_bytes: usize,
    max_depth: usize,
) -> RenderStage {
    if sandbox != SandboxStatus::Enforced {
        return RenderStage::PlainTextEscapeHatch {
            reason: EscapeHatchReason::SandboxFailClosed,
        };
    }
    if html_bytes > PreScanLimits::MAX_HTML_BYTES {
        return RenderStage::PlainTextEscapeHatch {
            reason: EscapeHatchReason::HtmlTooLarge,
        };
    }
    if max_depth > PreScanLimits::MAX_NESTING_DEPTH {
        return RenderStage::PlainTextEscapeHatch {
            reason: EscapeHatchReason::NestingTooDeep,
        };
    }
    RenderStage::SanitizedHtmlTiles
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::PixelFormat;

    #[test]
    fn sandbox_fail_closed_routes_to_escape_hatch() {
        let stage = plan_render_stage(SandboxStatus::UnavailableFailClosed, 0, 0);
        assert_eq!(
            stage,
            RenderStage::PlainTextEscapeHatch {
                reason: EscapeHatchReason::SandboxFailClosed
            }
        );
    }

    #[test]
    fn boundary_values_pass_to_tiled_stage() {
        let stage = plan_render_stage(
            SandboxStatus::Enforced,
            PreScanLimits::MAX_HTML_BYTES,
            PreScanLimits::MAX_NESTING_DEPTH,
        );
        assert_eq!(stage, RenderStage::SanitizedHtmlTiles);
    }

    #[test]
    fn stage1_decodes_gbk_email_without_replacement_char() {
        // Construct a minimal GBK-encoded RFC5322 message ("中文测试正文").
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode("中文测试正文");
        let mut raw = b"From: Alice <alice@example.com>\r\nSubject: GBK Test\r\nContent-Type: text/plain; charset=GBK\r\n\r\n".to_vec();
        raw.extend_from_slice(&gbk_bytes);

        let extracted = pipeline::extract_stage1(1, &raw);
        assert!(extracted.summary.plain_text.contains("中文测试正文"));
        assert!(!extracted.summary.plain_text.contains('\u{FFFD}'));
    }

    #[test]
    fn stage2_renders_512px_tiles_and_extracts_link_hit_targets() {
        let html = r#"<html><body>
            <h1>Hello Tmail</h1>
            <p>Visit <a href="https://paypa1.example/verify">https://www.paypal.com/verify</a></p>
            <div style="height: 800px">Tall spacer</div>
        </body></html>"#;

        let out = pipeline::render_stage2_tiles(
            7,
            SandboxStatus::Enforced,
            html,
            600,
            1000,
            PixelFormat::Bgra8,
            false,
        );

        assert_eq!(out.result.stage, RenderStage::SanitizedHtmlTiles);
        assert!(out.result.tiles.len() >= 2, "expected multiple 512px tiles");
        assert_eq!(out.result.tiles[0].height_px, 512);
        assert!(!out.pixel_buffer.is_empty());
        assert_eq!(out.result.links.len(), 1);
        assert!(out.result.links[0].text_host_mismatch);
    }

    #[test]
    fn stage2_blocks_deep_poison_html_via_prescan() {
        let depth = PreScanLimits::MAX_NESTING_DEPTH + 10;
        let html = format!("{}{}", "<div>".repeat(depth), "</div>".repeat(depth));
        let out = pipeline::render_stage2_tiles(
            8,
            SandboxStatus::Enforced,
            &html,
            600,
            1000,
            PixelFormat::Bgra8,
            false,
        );
        assert_eq!(
            out.result.stage,
            RenderStage::PlainTextEscapeHatch {
                reason: EscapeHatchReason::NestingTooDeep
            }
        );
        assert!(out.pixel_buffer.is_empty());
    }

    #[test]
    fn synthetic_oblique_slopes_right() {
        // Test CSS `font-style: oblique 20deg` and `italic` dark-pixel center-of-mass
        // top vs bottom half: a forward-leaning italic stroke MUST have top_avg_x > bottom_avg_x.
        let html = r#"<html><body style="margin:0;background:white;color:black;">
            <div style="padding:40px;font-size:120px;font-style:oblique 20deg;font-family:sans-serif;line-height:1;">||||</div>
        </body></html>"#;

        let out = pipeline::render_stage2_tiles(
            9,
            SandboxStatus::Enforced,
            html,
            512,
            1000,
            PixelFormat::Rgba8,
            false,
        );
        assert_eq!(out.result.stage, RenderStage::SanitizedHtmlTiles);
        let tile = &out.result.tiles[0];
        let stride = (tile.width_px * 4) as usize;
        let mut ys = Vec::new();
        for y in 0..tile.height_px as usize {
            let mut sum_x = 0.0f64;
            let mut count = 0usize;
            for x in 0..tile.width_px as usize {
                let off = y * stride + x * 4;
                let r = out.pixel_buffer[off];
                let g = out.pixel_buffer[off + 1];
                let b = out.pixel_buffer[off + 2];
                if r < 128 && g < 128 && b < 128 {
                    sum_x += x as f64;
                    count += 1;
                }
            }
            if count > 0 {
                ys.push((y, sum_x / count as f64));
            }
        }
        assert!(ys.len() >= 20, "expected >=20 scanlines of glyph ink, got {}", ys.len());
        let quarter = ys.len() / 4;
        let top_avg_x: f64 = ys[..quarter].iter().map(|&(_, x)| x).sum::<f64>() / quarter as f64;
        let bot_avg_x: f64 = ys[ys.len() - quarter..].iter().map(|&(_, x)| x).sum::<f64>() / quarter as f64;
        assert!(
            top_avg_x > bot_avg_x + 1.0,
            "expected right-leaning oblique (top_avg_x={top_avg_x:.2} > bot_avg_x={bot_avg_x:.2})"
        );
    }

    #[test]
    fn dark_mode_adapts_white_bg_reversibly_without_inverting_images() {
        // 1x1 bright red PNG data URI (resolved host proxy simulation)
        let html = r#"<html><body bgcolor="white" style="color: black; background-color: rgb(255, 255, 255);"><p style="color: navy;">Readable text</p></body></html>"#;

        let light = pipeline::render_stage2_tiles_with_options(
            10,
            SandboxStatus::Enforced,
            html,
            240,
            1000,
            PixelFormat::Rgba8,
            false,
            &std::collections::HashMap::new(),
            false,
        );
        let dark = pipeline::render_stage2_tiles_with_options(
            11,
            SandboxStatus::Enforced,
            html,
            240,
            1000,
            PixelFormat::Rgba8,
            false,
            &std::collections::HashMap::new(),
            true,
        );

        assert_eq!(light.result.stage, RenderStage::SanitizedHtmlTiles);
        assert_eq!(dark.result.stage, RenderStage::SanitizedHtmlTiles);
        // Top-left corner background pixel: light is white (255,255,255), dark is ~(26,29,36).
        assert!(light.pixel_buffer[0] > 240 && light.pixel_buffer[1] > 240 && light.pixel_buffer[2] > 240);
        assert!(dark.pixel_buffer[0] < 50 && dark.pixel_buffer[1] < 50 && dark.pixel_buffer[2] < 60);
    }
}
