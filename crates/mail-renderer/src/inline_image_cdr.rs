//! Sandboxed Content Disarm & Reconstruction (CDR) for inline `cid:` and `data:image/*`
//! images inside `tmail-content-worker`.
//!
//! Enforces strict passive bitmap magic-byte whitelisting (`PNG`/`JPEG`/`GIF`/`WebP`/`ICO`),
//! rejects disguised executables (`PE`/`ELF`/`Mach-O`), scripts, HTML, and `SVG` regardless
//! of claimed MIME `Content-Type`, enforces per-image and per-email pixel/allocation quotas,
//! and re-encodes decoded RGBA pixels into a fresh PNG so EXIF metadata, malicious chunks,
//! and appended polyglot payloads are completely stripped before Blitz paints a single pixel.

use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder as _, ImageFormat, ImageReader, Limits, RgbaImage};
use std::io::Cursor;

pub const MAX_INLINE_IMAGE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_INLINE_IMAGES_PER_EMAIL: usize = 64;
pub const MAX_INLINE_TOTAL_DECODED_PIXELS: u64 = 16_000_000;
pub const MAX_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;

pub const STD_RASTER_MAX_DIM: u32 = 4096;
pub const STD_RASTER_MAX_SRC_PIXELS: u64 = 8_000_000;
pub const JPEG_MAX_DIM: u32 = 16_384;
pub const JPEG_MAX_SRC_PIXELS: u64 = 64_000_000;
pub const TARGET_MAX_OUTPUT_DIM: u32 = 1600;
pub const TARGET_MAX_OUTPUT_PIXELS: u64 = 1_920_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassiveBitmapKind {
    Png,
    Jpeg,
    Gif,
    Webp,
    Ico,
}

#[derive(Debug, Clone, Default)]
pub struct InlineImageBudget {
    pub count: usize,
    pub total_output_pixels: u64,
}

/// Strictly identifies passive raster bitmaps by file-header magic bytes only.
/// Rejects `SVG`, `HTML`, `PE`/`ELF`/`Mach-O` executables, scripts, archives, and PDFs.
pub fn detect_passive_bitmap_magic(bytes: &[u8]) -> Option<PassiveBitmapKind> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(PassiveBitmapKind::Png);
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(PassiveBitmapKind::Jpeg);
    }
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some(PassiveBitmapKind::Gif);
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some(PassiveBitmapKind::Webp);
    }
    if bytes.len() >= 4 && bytes[0..4] == [0x00, 0x00, 0x01, 0x00] {
        return Some(PassiveBitmapKind::Ico);
    }
    None
}

/// Full CDR pipeline for an untrusted inline image (`cid:` or `data:image/*`):
/// 1) Enforces byte limit & passive bitmap magic-byte whitelist.
/// 2) Decodes within strict dimension/pixel/memory quotas (IDCT downsampling for large JPEGs).
/// 3) Clamps output resolution & updates cumulative per-email pixel budget.
/// 4) Re-encodes pure RGBA pixels into a clean PNG, stripping EXIF/chunks/polyglot trailers.
pub fn sanitize_inline_image_cdr(
    raw_bytes: &[u8],
    budget: &mut InlineImageBudget,
) -> Result<Vec<u8>, String> {
    if raw_bytes.is_empty() {
        return Err("empty inline image payload".to_owned());
    }
    if raw_bytes.len() > MAX_INLINE_IMAGE_BYTES {
        return Err(format!(
            "inline image exceeds {} byte limit",
            MAX_INLINE_IMAGE_BYTES
        ));
    }
    if budget.count >= MAX_INLINE_IMAGES_PER_EMAIL {
        return Err(format!(
            "inline image count exceeds {} per-email limit",
            MAX_INLINE_IMAGES_PER_EMAIL
        ));
    }

    let kind = detect_passive_bitmap_magic(raw_bytes).ok_or_else(|| {
        "inline image rejected: magic bytes are not an allowed passive bitmap (PNG/JPEG/GIF/WebP/ICO)".to_owned()
    })?;

    let rgba = match kind {
        PassiveBitmapKind::Jpeg => decode_jpeg_with_idct(raw_bytes)?,
        other => decode_standard_raster(raw_bytes, other)?,
    };

    let (w, h) = rgba.dimensions();
    let out_pixels = u64::from(w).saturating_mul(u64::from(h));
    if budget.total_output_pixels.saturating_add(out_pixels) > MAX_INLINE_TOTAL_DECODED_PIXELS {
        return Err(format!(
            "inline images exceed {} cumulative pixel budget",
            MAX_INLINE_TOTAL_DECODED_PIXELS
        ));
    }

    let mut clean_png = Vec::new();
    PngEncoder::new(&mut clean_png)
        .write_image(rgba.as_raw(), w, h, ColorType::Rgba8.into())
        .map_err(|e| format!("inline CDR PNG re-encode failed: {e}"))?;

    budget.count += 1;
    budget.total_output_pixels = budget.total_output_pixels.saturating_add(out_pixels);
    Ok(clean_png)
}

fn decode_jpeg_with_idct(bytes: &[u8]) -> Result<RgbaImage, String> {
    let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(bytes));
    decoder
        .read_info()
        .map_err(|e| format!("inline JPEG header read failed: {e}"))?;
    let info = decoder
        .info()
        .ok_or_else(|| "inline JPEG missing frame info".to_owned())?;
    let src_w = u32::from(info.width);
    let src_h = u32::from(info.height);
    let src_px = u64::from(src_w) * u64::from(src_h);
    if src_w == 0
        || src_h == 0
        || src_w > JPEG_MAX_DIM
        || src_h > JPEG_MAX_DIM
        || src_px > JPEG_MAX_SRC_PIXELS
    {
        return Err(format!(
            "inline JPEG dimensions {src_w}x{src_h} exceed 16384/64MP quota"
        ));
    }

    let mut div = 1u32;
    while (src_w.div_ceil(div) > STD_RASTER_MAX_DIM
        || src_h.div_ceil(div) > STD_RASTER_MAX_DIM
        || u64::from(src_w.div_ceil(div)) * u64::from(src_h.div_ceil(div))
            > TARGET_MAX_OUTPUT_PIXELS)
        && div < 8
    {
        div *= 2;
    }
    let target_w = src_w.div_ceil(div).max(1) as u16;
    let target_h = src_h.div_ceil(div).max(1) as u16;
    if div > 1 {
        let _ = decoder
            .scale(target_w, target_h)
            .map_err(|e| format!("inline JPEG IDCT scale failed: {e}"))?;
    }

    let pixels = decoder
        .decode()
        .map_err(|e| format!("inline JPEG decode failed: {e}"))?;
    let final_info = decoder
        .info()
        .ok_or_else(|| "inline JPEG missing decoded info".to_owned())?;
    let w = u32::from(final_info.width);
    let h = u32::from(final_info.height);
    let rgba = match final_info.pixel_format {
        jpeg_decoder::PixelFormat::RGB24 => {
            let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for rgb in pixels.chunks_exact(3) {
                out.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
            }
            out
        }
        jpeg_decoder::PixelFormat::L8 => {
            let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for &g in &pixels {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        jpeg_decoder::PixelFormat::L16 => {
            let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for pair in pixels.chunks_exact(2) {
                out.extend_from_slice(&[pair[0], pair[0], pair[0], 255]);
            }
            out
        }
        jpeg_decoder::PixelFormat::CMYK32 => {
            let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for cmyk in pixels.chunks_exact(4) {
                let c = f32::from(cmyk[0]) / 255.0;
                let m = f32::from(cmyk[1]) / 255.0;
                let y = f32::from(cmyk[2]) / 255.0;
                let k = f32::from(cmyk[3]) / 255.0;
                let r = ((1.0 - c) * (1.0 - k) * 255.0).round() as u8;
                let g = ((1.0 - m) * (1.0 - k) * 255.0).round() as u8;
                let b = ((1.0 - y) * (1.0 - k) * 255.0).round() as u8;
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
    };
    let img = RgbaImage::from_raw(w, h, rgba)
        .ok_or_else(|| "inline JPEG decoded buffer dimension mismatch".to_owned())?;
    Ok(clamp_output_image(img))
}

fn decode_standard_raster(bytes: &[u8], kind: PassiveBitmapKind) -> Result<RgbaImage, String> {
    let fmt = match kind {
        PassiveBitmapKind::Png => ImageFormat::Png,
        PassiveBitmapKind::Gif => ImageFormat::Gif,
        PassiveBitmapKind::Webp => ImageFormat::WebP,
        PassiveBitmapKind::Ico => ImageFormat::Ico,
        PassiveBitmapKind::Jpeg => unreachable!(),
    };

    let make_limits = || {
        let mut limits = Limits::default();
        limits.max_image_width = Some(STD_RASTER_MAX_DIM);
        limits.max_image_height = Some(STD_RASTER_MAX_DIM);
        limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);
        limits
    };

    let mut dim_reader = ImageReader::with_format(Cursor::new(bytes), fmt);
    dim_reader.limits(make_limits());
    let (src_w, src_h) = dim_reader
        .into_dimensions()
        .map_err(|e| format!("inline raster dimensions failed: {e}"))?;
    let src_px = u64::from(src_w) * u64::from(src_h);
    if src_w == 0
        || src_h == 0
        || src_w > STD_RASTER_MAX_DIM
        || src_h > STD_RASTER_MAX_DIM
        || src_px > STD_RASTER_MAX_SRC_PIXELS
    {
        return Err(format!(
            "inline raster {src_w}x{src_h} exceeds 4096/8MP standard quota"
        ));
    }

    let mut dec_reader = ImageReader::with_format(Cursor::new(bytes), fmt);
    dec_reader.limits(make_limits());
    let dyn_img = dec_reader
        .decode()
        .map_err(|e| format!("inline raster decode failed: {e}"))?;
    Ok(clamp_output_image(dyn_img.to_rgba8()))
}

fn clamp_output_image(img: RgbaImage) -> RgbaImage {
    let (w, h) = img.dimensions();
    let px_ratio = if u64::from(w) * u64::from(h) > TARGET_MAX_OUTPUT_PIXELS {
        ((TARGET_MAX_OUTPUT_PIXELS as f64) / (f64::from(w) * f64::from(h))).sqrt()
    } else {
        1.0
    };
    let dim_ratio = if w > TARGET_MAX_OUTPUT_DIM || h > TARGET_MAX_OUTPUT_DIM {
        f64::from(TARGET_MAX_OUTPUT_DIM) / f64::from(w.max(h))
    } else {
        1.0
    };
    let scale = px_ratio.min(dim_ratio);
    if scale >= 0.999 {
        return img;
    }
    let nw = ((f64::from(w) * scale).round() as u32).max(1);
    let nh = ((f64::from(h) * scale).round() as u32).max(1);
    image::imageops::resize(&img, nw, nh, image::imageops::FilterType::Triangle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_png_bytes() -> Vec<u8> {
        let img = RgbaImage::from_pixel(4, 4, image::Rgba([20, 120, 220, 255]));
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(img.as_raw(), 4, 4, ColorType::Rgba8.into())
            .unwrap();
        out
    }

    #[test]
    fn rejects_svg_pe_elf_html_and_strips_polyglot_trailer_from_png() {
        let mut budget = InlineImageBudget::default();

        // 1) Disguised SVG, PE (.exe), ELF, HTML must all be rejected.
        assert!(sanitize_inline_image_cdr(b"<svg onload=alert(1)></svg>", &mut budget).is_err());
        assert!(sanitize_inline_image_cdr(b"MZ\x90\x00fake-pe-executable", &mut budget).is_err());
        assert!(sanitize_inline_image_cdr(b"\x7fELFfake-linux-binary", &mut budget).is_err());
        assert!(sanitize_inline_image_cdr(b"<html><script>evil()</script></html>", &mut budget).is_err());
        assert_eq!(budget.count, 0);

        // 2) Polyglot PNG with appended malicious trailer is decoded and re-encoded cleanly,
        //    stripping 100% of the appended payload.
        let mut polyglot = sample_png_bytes();
        let marker = b"MZ_HIDDEN_POLYGLOT_PAYLOAD_EICAR_MARKER";
        polyglot.extend_from_slice(marker);

        let cleaned = sanitize_inline_image_cdr(&polyglot, &mut budget).unwrap();
        assert_eq!(detect_passive_bitmap_magic(&cleaned), Some(PassiveBitmapKind::Png));
        assert!(
            !cleaned.windows(marker.len()).any(|w| w == marker),
            "CDR re-encoded PNG must strip appended polyglot trailer"
        );
        assert_eq!(budget.count, 1);
        assert_eq!(budget.total_output_pixels, 16);
    }

    #[test]
    fn rejects_corrupted_magic_spoofed_png() {
        let mut budget = InlineImageBudget::default();
        let mut fake_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        fake_png.extend_from_slice(b"not-valid-png-chunks-at-all");
        assert!(sanitize_inline_image_cdr(&fake_png, &mut budget).is_err());
        assert_eq!(budget.count, 0);
    }
}
