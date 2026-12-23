//! Sandboxed bounded pure-Rust PDF preview & active-threat stripper (`tmail-content-worker`).
//!
//! Strictly enforces size (`16 MiB`), page (`50`), and `/FlateDecode` bomb (`8 MiB`, `100:1`)
//! budgets, detects and strips active PDF threats (`/JavaScript`, `/OpenAction`, `/Launch`, etc.),
//! and renders sanitized page text via Blitz + Vello CPU 512 px tiles (Fail-Closed when un-sandboxed).

use flate2::read::ZlibDecoder;
use mail_core::ipc::{PdfPreviewRequest, PdfPreviewResult};
use mail_core::{EscapeHatchReason, RenderStage, SandboxStatus};
use std::collections::HashMap;
use std::io::Read;

pub const MAX_PDF_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PDF_PAGES: u32 = 50;
pub const MAX_PDF_STREAMS: usize = 256;
pub const MAX_PDF_STREAM_DECOMPRESSED: usize = 8 * 1024 * 1024;
pub const MAX_DECOMPRESS_RATIO: usize = 100;

#[derive(Debug, Clone)]
pub struct RenderedPdfPreview {
    pub result: PdfPreviewResult,
    pub pixel_buffer: Vec<u8>,
}

const ACTIVE_THREAT_MARKERS: &[&str] = &[
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/RichMedia",
    "/EmbeddedFile",
    "/GoToR",
];

fn detect_active_threats(raw: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    for marker in ACTIVE_THREAT_MARKERS {
        let needle = marker.as_bytes();
        if raw.windows(needle.len()).any(|w| w == needle) {
            found.push((*marker).to_owned());
        }
    }
    found
}

fn parse_pdf_version(raw: &[u8]) -> String {
    if !raw.starts_with(b"%PDF-") {
        return "invalid".to_owned();
    }
    let rest = &raw[5..raw.len().min(12)];
    let ver: String = rest
        .iter()
        .take_while(|&&b| b.is_ascii_digit() || b == b'.')
        .map(|&b| b as char)
        .collect();
    if ver.is_empty() {
        "1.x".to_owned()
    } else {
        ver
    }
}

fn count_pdf_pages(raw: &[u8]) -> u32 {
    let text = String::from_utf8_lossy(raw);
    let mut count = 0u32;
    for (idx, _) in text.match_indices("/Type") {
        let tail = text[idx + 5..].trim_start();
        if tail.starts_with("/Page") && !tail.starts_with("/Pages") {
            count = count.saturating_add(1);
            if count >= MAX_PDF_PAGES {
                break;
            }
        }
    }
    count.max(1)
}

fn extract_pdf_text_operators(stream_text: &str, out: &mut String) {
    let bytes = stream_text.as_bytes();
    let mut i = 0usize;
    let mut in_paren = false;
    let mut escaped = false;
    let mut cur = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if in_paren {
            if escaped {
                match b {
                    b'n' => cur.push('\n'),
                    b'r' => cur.push('\r'),
                    b't' => cur.push('\t'),
                    _ => cur.push(b as char),
                }
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b')' {
                in_paren = false;
                if !cur.trim().is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(cur.trim());
                }
                cur.clear();
            } else if b.is_ascii_graphic() || b == b' ' {
                cur.push(b as char);
            }
        } else if b == b'(' {
            in_paren = true;
            cur.clear();
        }
        i += 1;
    }
}

fn extract_streams_and_text(raw: &[u8], stripped_threats: &mut Vec<String>) -> String {
    let mut extracted = String::new();
    let mut pos = 0usize;
    let mut total_decompressed = 0usize;
    let mut stream_count = 0usize;

    while let Some(rel_start) = raw[pos..].windows(6).position(|w| w == b"stream") {
        let s_idx = pos + rel_start + 6;
        let data_start = if raw.get(s_idx..s_idx + 2) == Some(b"\r\n") {
            s_idx + 2
        } else if raw.get(s_idx) == Some(&b'\n') || raw.get(s_idx) == Some(&b'\r') {
            s_idx + 1
        } else {
            pos = s_idx;
            continue;
        };
        let Some(rel_end) = raw[data_start..].windows(9).position(|w| w == b"endstream") else {
            break;
        };
        stream_count += 1;
        if stream_count > MAX_PDF_STREAMS {
            if !stripped_threats
                .iter()
                .any(|t| t == "BoundedPdfStreamCountBlocked")
            {
                stripped_threats.push("BoundedPdfStreamCountBlocked".to_owned());
            }
            break;
        }
        let stream_bytes = raw[data_start..data_start + rel_end].trim_ascii_end();
        let dict_prefix = &raw[pos..pos + rel_start];
        let is_flate = dict_prefix
            .windows(b"/FlateDecode".len())
            .any(|w| w == b"/FlateDecode");

        if is_flate && !stream_bytes.is_empty() {
            let remaining = MAX_PDF_STREAM_DECOMPRESSED.saturating_sub(total_decompressed);
            if remaining == 0 {
                if !stripped_threats.iter().any(|t| t == "BoundedFlateBombBlocked") {
                    stripped_threats.push("BoundedFlateBombBlocked".to_owned());
                }
                break;
            }
            let mut decoder = ZlibDecoder::new(stream_bytes);
            let mut limited = decoder.by_ref().take((remaining + 1) as u64);
            let mut decompressed = Vec::new();
            if limited.read_to_end(&mut decompressed).is_ok() {
                let ratio = decompressed.len() / stream_bytes.len().max(1);
                if decompressed.len() > remaining || ratio > MAX_DECOMPRESS_RATIO {
                    if !stripped_threats.iter().any(|t| t == "BoundedFlateBombBlocked") {
                        stripped_threats.push("BoundedFlateBombBlocked".to_owned());
                    }
                    break;
                }
                total_decompressed = total_decompressed.saturating_add(decompressed.len());
                let s = String::from_utf8_lossy(&decompressed);
                if s.contains("BT") && (s.contains("Tj") || s.contains("TJ")) {
                    extract_pdf_text_operators(&s, &mut extracted);
                }
            }
        } else {
            let s = String::from_utf8_lossy(stream_bytes);
            if s.contains("BT") && (s.contains("Tj") || s.contains("TJ")) {
                extract_pdf_text_operators(&s, &mut extracted);
            }
        }

        pos = data_start + rel_end + 9;
        if extracted.len() >= 128 * 1024 {
            break;
        }
    }

    extracted
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Inspects untrusted PDF bytes under strict size/bomb limits, strips active threats,
/// and renders sanitized pages via Blitz CPU tiles (or Fail-Closed text when un-sandboxed).
pub fn inspect_and_render_pdf_preview(
    req: &PdfPreviewRequest,
    sandbox: SandboxStatus,
    raw_pdf: &[u8],
) -> RenderedPdfPreview {
    if !raw_pdf.starts_with(b"%PDF-") {
        return RenderedPdfPreview {
            result: PdfPreviewResult {
                request_id: req.request_id,
                stage: RenderStage::PlainTextEscapeHatch {
                    reason: EscapeHatchReason::HtmlTooLarge,
                },
                page_count: 0,
                pdf_version: "invalid".to_owned(),
                stripped_threats: vec!["InvalidPdfHeader".to_owned()],
                extracted_text: "Not a valid %PDF- document.".to_owned(),
                document_height_px: 0,
                pixel_format: req.pixel_format,
                tiles: Vec::new(),
            },
            pixel_buffer: Vec::new(),
        };
    }

    if raw_pdf.len() > MAX_PDF_BYTES {
        return RenderedPdfPreview {
            result: PdfPreviewResult {
                request_id: req.request_id,
                stage: RenderStage::PlainTextEscapeHatch {
                    reason: EscapeHatchReason::HtmlTooLarge,
                },
                page_count: 0,
                pdf_version: parse_pdf_version(raw_pdf),
                stripped_threats: vec!["Exceeded16MiBPdfCap".to_owned()],
                extracted_text: "PDF exceeded 16 MiB sandbox preview cap.".to_owned(),
                document_height_px: 0,
                pixel_format: req.pixel_format,
                tiles: Vec::new(),
            },
            pixel_buffer: Vec::new(),
        };
    }

    let pdf_version = parse_pdf_version(raw_pdf);
    let page_count = count_pdf_pages(raw_pdf);
    let mut stripped_threats = detect_active_threats(raw_pdf);
    let extracted_raw = extract_streams_and_text(raw_pdf, &mut stripped_threats);
    let extracted_text = if extracted_raw.trim().is_empty() {
        "No extractable plain-text PDF operators found (vector/scanned PDF).".to_owned()
    } else {
        extracted_raw
    };

    if sandbox != SandboxStatus::Enforced {
        return RenderedPdfPreview {
            result: PdfPreviewResult {
                request_id: req.request_id,
                stage: RenderStage::PlainTextEscapeHatch {
                    reason: EscapeHatchReason::SandboxFailClosed,
                },
                page_count,
                pdf_version,
                stripped_threats,
                extracted_text,
                document_height_px: 0,
                pixel_format: req.pixel_format,
                tiles: Vec::new(),
            },
            pixel_buffer: Vec::new(),
        };
    }

    let threat_banner = if stripped_threats.is_empty() {
        "<p style=\"color: rgb(22, 101, 52);\">Active PDF threats: None detected</p>".to_owned()
    } else {
        format!(
            "<p style=\"color: rgb(185, 28, 28);\">Stripped active PDF threats: {}</p>",
            escape_html(&stripped_threats.join(", "))
        )
    };
    let safe_html = format!(
        "<!doctype html><html><body><h3>{} (PDF {}, {} page(s))</h3>{}<div style=\"padding: 8px; border: 1px solid rgb(203, 213, 225);\"><pre>{}</pre></div></body></html>",
        escape_html(&req.filename),
        escape_html(&pdf_version),
        page_count,
        threat_banner,
        escape_html(&extracted_text),
    );

    let rendered = crate::pipeline::render_stage2_tiles_with_options(
        req.request_id,
        sandbox,
        &safe_html,
        req.viewport_width_px,
        req.scale_factor_milli,
        req.pixel_format,
        false,
        &HashMap::new(),
        req.dark_mode_adapt,
    );

    RenderedPdfPreview {
        result: PdfPreviewResult {
            request_id: req.request_id,
            stage: rendered.result.stage,
            page_count,
            pdf_version,
            stripped_threats,
            extracted_text,
            document_height_px: rendered.result.document_height_px,
            pixel_format: rendered.result.pixel_format,
            tiles: rendered.result.tiles,
        },
        pixel_buffer: rendered.pixel_buffer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use mail_core::PixelFormat;
    use std::io::Write as _;

    #[test]
    fn pdf_preview_strips_javascript_and_renders_tiles_or_fails_closed() {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"BT /F1 12 Tf (Quarterly Security Audit) Tj ET")
            .unwrap();
        let flate_stream = enc.finish().unwrap();

        let mut pdf = Vec::new();
        pdf.extend_from_slice(
            b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R /JS (app.alert(1)) >> endobj\n",
        );
        pdf.extend_from_slice(b"2 0 obj << /Type /Page /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&flate_stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let req = PdfPreviewRequest {
            request_id: 1,
            account_id: "acct".to_owned(),
            attachment_id: "att-1".to_owned(),
            filename: "report.pdf".to_owned(),
            raw_byte_len: pdf.len(),
            viewport_width_px: 600,
            scale_factor_milli: 1000,
            pixel_format: PixelFormat::Bgra8,
            dark_mode_adapt: false,
        };

        let enforced = inspect_and_render_pdf_preview(&req, SandboxStatus::Enforced, &pdf);
        assert_eq!(enforced.result.stage, RenderStage::SanitizedHtmlTiles);
        assert_eq!(enforced.result.pdf_version, "1.7");
        assert!(enforced.result.stripped_threats.contains(&"/OpenAction".to_owned()));
        assert!(enforced.result.stripped_threats.contains(&"/JS".to_owned()));
        assert!(enforced.result.extracted_text.contains("Quarterly Security Audit"));
        assert!(!enforced.pixel_buffer.is_empty());

        let fail_closed =
            inspect_and_render_pdf_preview(&req, SandboxStatus::UnavailableFailClosed, &pdf);
        assert_eq!(
            fail_closed.result.stage,
            RenderStage::PlainTextEscapeHatch {
                reason: EscapeHatchReason::SandboxFailClosed
            }
        );
        assert!(fail_closed.pixel_buffer.is_empty());
    }

    #[test]
    fn stops_parsing_when_pdf_stream_count_or_cumulative_flate_cap_exceeded() {
        let mut many = b"%PDF-1.7\n1 0 obj << /Type /Page >> endobj\n".to_vec();
        for _ in 0..=MAX_PDF_STREAMS {
            many.extend_from_slice(b"2 0 obj << >>\nstream\nBT (Hi) Tj ET\nendstream\nendobj\n");
        }
        many.extend_from_slice(b"%%EOF\n");
        let req = PdfPreviewRequest {
            request_id: 2,
            account_id: "acct".to_owned(),
            attachment_id: "att-2".to_owned(),
            filename: "many.pdf".to_owned(),
            raw_byte_len: many.len(),
            viewport_width_px: 400,
            scale_factor_milli: 1000,
            pixel_format: PixelFormat::Bgra8,
            dark_mode_adapt: false,
        };
        let out = inspect_and_render_pdf_preview(&req, SandboxStatus::Enforced, &many);
        assert!(out
            .result
            .stripped_threats
            .contains(&"BoundedPdfStreamCountBlocked".to_owned()));
    }
}
