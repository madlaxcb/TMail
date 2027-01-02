//! Adversarial HTML, CSS, SVG, and streaming pre-scan corpus tests for `mail-renderer`.

use mail_core::{EscapeHatchReason, PixelFormat, RenderStage, SandboxStatus};
use mail_renderer::css_sanitize::{sanitize_css_stylesheet, sanitize_inline_style};
use mail_renderer::pipeline::{extract_stage1, render_stage2_tiles_with_images};
use mail_renderer::pre_scan::pre_scan_html;
use mail_renderer::sanitize::{sanitize_email_html, sanitize_email_html_with_resolved};
use mail_renderer::svg_sanitize::sanitize_svg;
use std::collections::HashMap;

#[test]
fn css_sanitizer_blocks_overlay_positioning_escapes_and_external_urls() {
    let evil_css = r#"
        @import url("https://track.invalid/a.css");
        @font-face { font-family: evil; src: url("https://track.invalid/f.woff2"); }
        .spoof {
            position: fixed;
            z-index: 999999;
            top: 0;
            background: url("https://track.invalid/p.png");
            background-image: image-set(url("https://track.invalid/2.png") 1x);
            width: 999999999px;
            color: rgb(10, 20, 30);
        }
        .banner { position: sticky; position: absolute; font-weight: bold; }
        .escaped { background: u\72l("https://track.invalid/esc.png"); }
    "#;
    let clean = sanitize_css_stylesheet(evil_css);
    let lower = clean.to_ascii_lowercase();
    assert!(!lower.contains("@import"));
    assert!(!lower.contains("@font-face"));
    assert!(!lower.contains("position"));
    assert!(!lower.contains("fixed"));
    assert!(!lower.contains("sticky"));
    assert!(!lower.contains("absolute"));
    assert!(!lower.contains("z-index"));
    assert!(!lower.contains("track.invalid"));
    assert!(!lower.contains("image-set"));
    assert!(!lower.contains("999999999"));
    assert!(lower.contains("font-weight"));
    assert!(lower.contains("rgb(10, 20, 30)"));

    let inline = sanitize_inline_style(
        "position: fixed; z-index: 9999; background: url(https://evil.invalid/1); padding: 8px;",
    );
    assert!(!inline.contains("fixed"));
    assert!(!inline.contains("z-index"));
    assert!(!inline.contains("evil.invalid"));
    assert!(inline.contains("padding"));
}

#[test]
fn html_sanitizer_blocks_ping_srcset_meta_base_form_and_untrusted_data_uri() {
    let raw = r#"
        <base href="https://evil.invalid/">
        <meta http-equiv="refresh" content="0;url=https://evil.invalid">
        <form action="https://evil.invalid/steal"><input name="pw"></form>
        <a href="https://safe.invalid" ping="https://track.invalid/ping">Read</a>
        <img src="https://cdn.example.invalid/a.png" srcset="https://track.invalid/b.png 2x">
        <img src="data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=">
    "#;
    let out = sanitize_email_html(raw, false);
    assert!(!out.html.contains("<base"));
    assert!(!out.html.contains("<meta"));
    assert!(!out.html.contains("<form"));
    assert!(!out.html.contains("ping="));
    assert!(!out.html.contains("srcset="));
    assert!(!out.html.contains("track.invalid"));
    assert!(!out.html.contains("data:image/svg+xml"));
    assert_eq!(out.blocked_remote_images, 1);

    // Only host-proxy-decoded safe `data:image/png;base64,...` map entries are substituted.
    let mut resolved = HashMap::new();
    resolved.insert(
        "https://cdn.example.invalid/a.png".to_owned(),
        "data:image/png;base64,iVBORw0KGgo=".to_owned(),
    );
    let injected = sanitize_email_html_with_resolved(raw, false, &resolved);
    assert!(injected.html.contains("data:image/png;base64,iVBORw0KGgo="));
    assert!(!injected.html.contains("data:image/svg+xml"));
    assert_eq!(injected.blocked_remote_images, 0);
}

#[test]
fn prescan_extracts_remote_urls_table_depth_and_aborts_on_deep_poison() {
    let nested_tables = "<table><tr><td>".repeat(5) + "cell" + &"</td></tr></table>".repeat(5);
    let rep = pre_scan_html(&nested_tables).expect("moderate table passes prescan");
    assert_eq!(rep.max_table_depth, 5);

    let poison_html = format!("<div>{}</div>", "<table><tr><td>".repeat(50));
    assert_eq!(
        pre_scan_html(&poison_html),
        Err(EscapeHatchReason::NestingTooDeep)
    );
}

#[test]
fn stage2_extracts_text_boxes_for_zero_reraster_find_overlay_and_svg_strips_exec() {
    let eml = concat!(
        "From: Alerts <alerts@example.invalid>\r\n",
        "Subject: Overlay Find Test\r\n",
        "Content-Type: text/html; charset=utf-8\r\n\r\n",
        "<html><body><h1>Security Report</h1><p>Find this keyword in overlay.</p>",
        "<img src=\"https://assets.example.invalid/logo.png\"></body></html>"
    );
    let s1 = extract_stage1(7, eml.as_bytes());
    assert_eq!(s1.summary.remote_resource_count, 1);
    assert_eq!(
        s1.summary.remote_image_urls,
        vec!["https://assets.example.invalid/logo.png".to_owned()]
    );

    let tiles = render_stage2_tiles_with_images(
        7,
        SandboxStatus::Enforced,
        s1.html_body.as_deref().unwrap(),
        640,
        1000,
        PixelFormat::Bgra8,
        false,
        &HashMap::new(),
    );
    assert_eq!(tiles.result.stage, RenderStage::SanitizedHtmlTiles);
    assert!(!tiles.result.tiles.is_empty());
    assert!(
        tiles
            .result
            .text_boxes
            .iter()
            .any(|tb| tb.text.contains("keyword in overlay")),
        "expected normalized text_boxes for UI Ctrl+F overlay"
    );

    let svg_clean = sanitize_svg(
        r#"<svg onload="x()"><script>bad()</script><foreignObject><p>x</p></foreignObject><circle cx="5" cy="5" r="4"/></svg>"#,
    )
    .unwrap();
    assert!(svg_clean.contains("<circle"));
    assert!(!svg_clean.contains("script"));
    assert!(!svg_clean.contains("foreignobject"));
}

#[test]
fn stage2_renders_authorized_remote_img_and_css_background_pixels() {
    use mail_core::ipc::TileMeta;
    // 1x1 opaque solid red PNG (RGBA 255, 0, 0, 255) encoded as base64 data URI.
    const RED_PNG_URI: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";
    let img_url = "https://cdn.example.invalid/hero.png";
    let bg_url = "https://cdn.example.invalid/bg.png";
    let html = format!(
        r#"<html><body><img src="{img_url}" width="48" height="48"><div style="width:48px;height:48px;background-image:url('{bg_url}');background-size:cover;"></div></body></html>"#
    );

    let rep = pre_scan_html(&html).expect("prescan ok");
    assert_eq!(rep.remote_image_urls, vec![img_url.to_owned(), bg_url.to_owned()]);
    assert_eq!(rep.external_img_count, 2);

    let mut resolved = HashMap::new();
    resolved.insert(img_url.to_owned(), RED_PNG_URI.to_owned());
    resolved.insert(bg_url.to_owned(), RED_PNG_URI.to_owned());

    let out = render_stage2_tiles_with_images(
        9,
        SandboxStatus::Enforced,
        &html,
        320,
        1000,
        PixelFormat::Rgba8,
        false,
        &resolved,
    );
    assert_eq!(out.result.stage, RenderStage::SanitizedHtmlTiles);
    assert!(out.result.document_height_px >= 96, "expected both 48px boxes in layout");
    let first: &TileMeta = &out.result.tiles[0];
    let slice = &out.pixel_buffer[first.byte_offset..first.byte_offset + first.byte_len];
    let stride = first.width_px as usize;
    let is_red = |px: &[u8]| px[0] > 200 && px[1] < 50 && px[2] < 50 && px[3] > 200;
    let mut img_red = 0usize;
    let mut bg_red = 0usize;
    let mut non_white = 0usize;
    for (idx, px) in slice.chunks_exact(4).enumerate() {
        let y = idx / stride;
        if px[0] < 250 || px[1] < 250 || px[2] < 250 {
            non_white += 1;
        }
        if is_red(px) {
            if y < 64 {
                img_red += 1;
            } else {
                bg_red += 1;
            }
        }
    }
    assert!(
        img_red >= 1500 && bg_red >= 1500,
        "expected both 48x48 red images to paint (img_red={img_red}, bg_red={bg_red}, non_white={non_white}, doc_h={})",
        out.result.document_height_px
    );
}

#[test]
fn stage2_renders_leemunroe_responsive_table_with_block_td_and_remote_images() {
    use mail_core::ipc::TileMeta;
    // 1x1 opaque solid red PNG (RGBA 255, 0, 0, 255) encoded as base64 data URI.
    const RED_PNG_URI: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";
    let logo_url = "https://s.example.invalid/special/fanbox/logo/bpsX52lP.png";
    let cover_url = "https://pixiv.example.invalid/cover/post1.png";
    let icon_url = "https://s.example.invalid/special/fanbox/icon/zYCFSbex.png";
    let html = format!(
        r#"<!doctype html>
<html>
<head>
<style>
  @media only screen and (max-width: 620px) {{
    table[class="body"] .container {{ width: 100% !important; }}
  }}
  .hidden-preheader {{ display: none; }}
</style>
</head>
<body>
  <div class="hidden-preheader">HIDDEN_PREHEADER_TOKEN</div>
  <table role="presentation" style="background-color: rgb(246, 246, 246); width: 100%;" width="100%">
    <tbody>
      <tr>
        <td>&nbsp;</td>
        <td style="display: block !important; margin: 0 auto !important; max-width: 580px; padding: 10px; width: 580px;">
          <div style="box-sizing: border-box; display: block; margin: 0 auto; max-width: 580px; padding: 10px;">
            <table role="presentation" width="100%" style="width: 100%;">
              <tbody><tr><td>
                <a href="https://link.example.invalid/logo"><img alt="Logo" src="{logo_url}" width="160" height="22" style="width: 160px; height: 22px;" /></a>
              </td></tr></tbody>
            </table>
          </div>
          <div style="box-sizing: border-box; display: block; margin: 0 auto; max-width: 580px; padding: 10px;">
            <table role="presentation" style="background: #fff; border-radius: 4px; width: 100%;" width="100%">
              <tbody>
                <tr>
                  <td style="font-size: 16px; padding: 24px;">
                    <a href="https://link.example.invalid/post">
                      <img alt="Cover" src="{cover_url}" width="480" height="180" style="width: 480px; height: 180px;" />
                    </a>
                    <p>WIP 2026-12-31</p>
                    <a href="https://link.example.invalid/cta">View Post</a>
                    <img alt="Icon" src="{icon_url}" width="24" height="24" style="width: 24px; height: 24px;" />
                    <a href="https://link.example.invalid/faq">FAQ</a>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </td>
        <td>&nbsp;</td>
      </tr>
    </tbody>
  </table>
</body>
</html>"#
    );

    let mut resolved = HashMap::new();
    resolved.insert(logo_url.to_owned(), RED_PNG_URI.to_owned());
    resolved.insert(cover_url.to_owned(), RED_PNG_URI.to_owned());
    resolved.insert(icon_url.to_owned(), RED_PNG_URI.to_owned());

    let out = render_stage2_tiles_with_images(
        10,
        SandboxStatus::Enforced,
        &html,
        720,
        1000,
        PixelFormat::Rgba8,
        false,
        &resolved,
    );
    assert_eq!(out.result.stage, RenderStage::SanitizedHtmlTiles);
    assert!(
        out.result.document_height_px >= 280,
        "leemunroe block-td table must not collapse; got doc_h={}",
        out.result.document_height_px
    );
    assert_eq!(out.result.links.len(), 4, "all 4 links should have geometry");
    for link in &out.result.links {
        assert!(
            link.bounds.width > 0.0 && link.bounds.height > 0.0,
            "link {} collapsed to 0x0: {:?}",
            link.href,
            link.bounds
        );
    }
    assert!(
        !out.result
            .text_boxes
            .iter()
            .any(|tb| tb.text.contains("HIDDEN_PREHEADER_TOKEN")),
        "display: none preheader must remain hidden"
    );
    let mut red_px = 0usize;
    for tile in &out.result.tiles {
        let t: &TileMeta = tile;
        let slice = &out.pixel_buffer[t.byte_offset..t.byte_offset + t.byte_len];
        for px in slice.chunks_exact(4) {
            if px[0] > 200 && px[1] < 50 && px[2] < 50 && px[3] > 200 {
                red_px += 1;
            }
        }
    }
    assert!(
        red_px >= 10_000,
        "expected remote images inside block-td responsive table to paint red pixels, got {red_px}"
    );
}
