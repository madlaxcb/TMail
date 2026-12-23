use mail_core::ipc::PdfPreviewRequest;
use mail_core::{PixelFormat, SandboxStatus};
use mail_renderer::css_sanitize::{sanitize_css_stylesheet, sanitize_inline_style};
use mail_renderer::pdf_preview::inspect_and_render_pdf_preview;
use mail_renderer::pipeline::extract_stage1;
use mail_renderer::pre_scan::pre_scan_html;
use mail_renderer::sanitize::sanitize_email_html;
use mail_renderer::svg_sanitize::sanitize_svg;

fn fuzz_iters() -> usize {
    std::env::var("TMAIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(500)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn mutate(&mut self, seeds: &[&[u8]], max_len: usize) -> Vec<u8> {
        let base = seeds[(self.next() as usize) % seeds.len()];
        let mut buf = base.to_vec();
        let ops = 1 + (self.next() as usize % 6);
        for _ in 0..ops {
            match self.next() % 5 {
                0 if !buf.is_empty() => {
                    let i = (self.next() as usize) % buf.len();
                    buf[i] ^= (self.next() as u8) | 1;
                }
                1 if buf.len() < max_len => {
                    let i = (self.next() as usize) % (buf.len() + 1);
                    buf.insert(i, self.next() as u8);
                }
                2 if buf.len() > 2 => {
                    let i = (self.next() as usize) % buf.len();
                    buf.remove(i);
                }
                3 if buf.len() < max_len => {
                    let slice = seeds[(self.next() as usize) % seeds.len()];
                    let take = slice.len().min(48);
                    buf.extend_from_slice(&slice[..take]);
                }
                _ => {
                    let new_len = (self.next() as usize) % (buf.len().max(1));
                    buf.truncate(new_len);
                }
            }
        }
        buf
    }
}

#[test]
fn deterministic_mutation_fuzz_renderer_six_surfaces() {
    let iters = fuzz_iters();
    let mut rng = Rng(0xA24B_AEF4_91D3_0C27);

    let mime_seeds: &[&[u8]] = &[
        b"From: Alice <a@example.com>\r\nSubject: Hi\r\nContent-Type: text/plain; charset=gbk\r\n\r\n\xb2\xe2\xca\xd4",
        b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<b>Hi</b>\r\n--b--",
        b"\xff\xfe\x00\x00invalid-mime",
    ];
    let html_seeds: &[&[u8]] = &[
        b"<div><script>alert(1)</script><p style=\"position:fixed;z-index:999\">hi</p><img src=\"https://evil.invalid/t.png\"></div>",
        b"<table><tr><td colspan=\"9999\"><div><div><b>deep</b></div></div></td></tr></table>",
        b"<a href=\"javascript:alert(1)\" ping=\"https://track.invalid\">x</a><svg onload=alert(1)></svg>",
    ];
    let css_seeds: &[&[u8]] = &[
        b"@import url(https://evil.invalid/x.css); body { position: fixed; z-index: 999999; background: url(cid:logo); }",
        b"position: sticky; top: 0; font-size: 999999px; color: red;",
        b"{{{ ;;; /* unterminated",
    ];
    let svg_seeds: &[&[u8]] = &[
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script><foreignObject><body onload=alert(1)></body></foreignObject><circle cx=\"5\" cy=\"5\" r=\"4\"/></svg>",
        b"<svg><use href=\"https://evil.invalid/a.svg#x\"/><image xlink:href=\"http://evil.invalid/i.png\"/></svg>",
        b"<svg><path d=\"M0 0 L10 10\" onclick=\"alert(1)\"/></svg>",
    ];
    let pdf_seeds: &[&[u8]] = &[
        b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R /JS (app.alert(1)) >> endobj\n2 0 obj << /Type /Page >> stream\nBT (Audit) Tj ET\nendstream endobj\n%%EOF",
        b"%PDF-1.4\n1 0 obj << /Filter /FlateDecode /EmbeddedFile /Launch >> stream\n\x78\x9c\xff\xffinvalid-flate\nendstream",
        b"not-a-pdf-header",
    ];

    for _ in 0..iters {
        let d_mime = rng.mutate(mime_seeds, 2048);
        let _ = extract_stage1(1, &d_mime);

        let d_html = String::from_utf8_lossy(&rng.mutate(html_seeds, 2048)).into_owned();
        let _ = pre_scan_html(&d_html);
        let clean_no_remote = sanitize_email_html(&d_html, false);
        assert!(!clean_no_remote.html.to_ascii_lowercase().contains("<script"));
        let _ = sanitize_email_html(&d_html, true);

        let d_css = String::from_utf8_lossy(&rng.mutate(css_seeds, 1024)).into_owned();
        let _ = sanitize_css_stylesheet(&d_css);
        let _ = sanitize_inline_style(&d_css);

        let d_svg = String::from_utf8_lossy(&rng.mutate(svg_seeds, 2048)).into_owned();
        if let Ok(cleaned_svg) = sanitize_svg(&d_svg) {
            let lower = cleaned_svg.to_ascii_lowercase();
            assert!(!lower.contains("<script"));
            assert!(!lower.contains("<foreignobject"));
        }

        // Surface 6: Sandboxed PDF parser & threat stripper (Fail-Closed mode avoids heavy raster overhead in 10k loop)
        let d_pdf = rng.mutate(pdf_seeds, 2048);
        let req = PdfPreviewRequest {
            request_id: 1,
            account_id: "fuzz".to_owned(),
            attachment_id: "att".to_owned(),
            filename: "fuzz.pdf".to_owned(),
            raw_byte_len: d_pdf.len(),
            viewport_width_px: 480,
            scale_factor_milli: 1000,
            pixel_format: PixelFormat::Rgba8,
            dark_mode_adapt: false,
        };
        let _ = inspect_and_render_pdf_preview(&req, SandboxStatus::UnavailableFailClosed, &d_pdf);
    }
}
