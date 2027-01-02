//! Inbound privacy engine & anti-TOCTOU remote image proxy.
//!
//! Security & privacy invariants (v1.5 §5.1):
//! - Zero automatic egress; every allowed or blocked fetch logs `EgressCategory::RemoteImageProxy`.
//! - Composite whitelist key `(sender_key, resource_origin)` with shared CDN detection;
//!   bare origin global allowlisting is refused.
//! - Anti-TOCTOU DNS Rebinding defense: resolves DNS once per redirect hop (`<= 5`),
//!   rejects all loopback/private/CGNAT/link-local/metadata/IPv4-mapped IPv6 addresses,
//!   and connects directly to the validated `SocketAddr` with explicit TLS SNI and
//!   disabled TLS Session Ticket resumption.
//! - Strips `Cookie`, `Referer`, `Authorization`, `If-None-Match`, `If-Modified-Since`.
//! - Dual-tier decode quotas: passive bitmap magic verification (rejects remote SVG/HTML),
//!   standard raster `<= 4096x4096 / 8 MP`, JPEG native IDCT downsampling up to `16384x16384 / 64 MP`,
//!   document budget (`<= 64` requests, `<= 20 MiB` download, `<= 16 MP` decoded pixels),
//!   and a global `DecodeByteSemaphore` preventing 60-image concurrent decode OOM.
//! - Compile-time `remote-content` Cargo feature allows stripping remote image fetching cleanly.

use mail_core::EgressCategory;
use mail_core::domain::RemoteWhitelistRule;
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::policy::EnterprisePolicy;
use mail_storage::db::MailDatabase;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Condvar, Mutex};
use std::time::Duration;
use url::Url;

pub const MAX_SINGLE_IMAGE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_DOC_REQUESTS: usize = 64;
pub const MAX_DOC_DOWNLOAD_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_DOC_DECODED_PIXELS: u64 = 16_000_000;
pub const MAX_REDIRECTS: usize = 5;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
pub const TOTAL_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10);
pub const GLOBAL_DECODE_BYTE_BUDGET: usize = 64 * 1024 * 1024;

pub const STD_RASTER_MAX_DIM: u32 = 4096;
pub const STD_RASTER_MAX_SRC_PIXELS: u64 = 8_000_000;
pub const JPEG_MAX_DIM: u32 = 16_384;
pub const JPEG_MAX_SRC_PIXELS: u64 = 64_000_000;
pub const TARGET_MAX_OUTPUT_DIM: u32 = 1600;
pub const TARGET_MAX_OUTPUT_PIXELS: u64 = 1_920_000;

const SHARED_CDN_SUFFIXES: &[&str] = &[
    "cloudfront.net",
    "mailchimp.com",
    "list-manage.com",
    "sendgrid.net",
    "googleusercontent.com",
    "akamaihd.net",
    "fastly.net",
    "amazonaws.com",
    "azureedge.net",
    "cdn.jsdelivr.net",
    "shopify.com",
    "hubspotusercontent.net",
];

/// Returns `true` when `host` belongs to a multi-tenant shared CDN where bare-origin
/// allowlisting would let unrelated senders piggyback tracking pixels.
pub fn is_shared_cdn_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    SHARED_CDN_SUFFIXES
        .iter()
        .any(|&sfx| lower == sfx || lower.ends_with(&format!(".{sfx}")))
}

/// Extracts canonical `scheme://host[:port]` origin from an HTTP(S) URL.
pub fn extract_origin(raw_url: &str) -> Result<String, String> {
    let url = Url::parse(raw_url.trim()).map_err(|e| format!("invalid remote URL: {e}"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("disallowed remote resource scheme `{scheme}`"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| "remote URL missing host".to_owned())?
        .to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    match url.port() {
        Some(p) if p != default_port => Ok(format!("{scheme}://{host}:{p}")),
        _ => Ok(format!("{scheme}://{host}")),
    }
}

/// Validates and builds a composite `(sender_key, resource_origin)` whitelist rule.
/// Rejects empty `sender_key` so bare-origin global rules cannot be created.
pub fn build_composite_whitelist_rule(
    sender_key: &str,
    raw_resource_url_or_origin: &str,
    now_ms: i64,
) -> Result<RemoteWhitelistRule, String> {
    let clean_sender = sender_key.trim().to_ascii_lowercase();
    if clean_sender.is_empty() || clean_sender == "*" {
        return Err("bare-origin global remote whitelist is forbidden; bind to sender or verified domain".to_owned());
    }
    let origin = extract_origin(raw_resource_url_or_origin)?;
    let parsed = Url::parse(&origin).map_err(|e| format!("origin parse failed: {e}"))?;
    let host = parsed.host_str().unwrap_or_default();
    let shared = is_shared_cdn_host(host);
    Ok(RemoteWhitelistRule {
        id: format!("rcw-{}-{}", clean_sender, origin),
        sender_key: clean_sender,
        resource_origin: origin,
        is_shared_cdn: shared,
        created_at_ms: now_ms,
    })
}

/// Returns `true` if `ip` is loopback, private, CGNAT, link-local/cloud metadata,
/// multicast, unspecified, documentation, or an IPv4-mapped IPv6 wrapping any of those.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local() // covers 169.254.169.254 cloud metadata
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) // IETF / TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // reserved
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // IPv4-compatible (::/96), excluding :: and ::1 already caught below.
    let is_ipv4_compat = seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0;
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48.
    let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xFF9B;
    // 6to4 2002::/16 — check embedded IPv4 address.
    let is_forbidden_6to4 = if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xFF) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xFF) as u8,
        );
        is_forbidden_v4(embedded)
    } else {
        false
    };
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ipv4_compat
        || is_nat64
        || is_forbidden_6to4
        || (seg[0] & 0xFE00) == 0xFC00 // fc00::/7 ULA
        || (seg[0] & 0xFFC0) == 0xFE80 // fe80::/10 link-local
        || (seg[0] == 0x2001 && seg[1] == 0x0DB8) // documentation
}

/// Global byte-budget semaphore limiting concurrent image decoding memory across threads.
pub struct DecodeByteSemaphore {
    max_bytes: usize,
    in_use: Mutex<usize>,
    cv: Condvar,
}

/// RAII permit automatically releasing reserved decode bytes on drop.
pub struct DecodeBytePermit<'a> {
    sem: &'a DecodeByteSemaphore,
    bytes: usize,
}

impl Drop for DecodeBytePermit<'_> {
    fn drop(&mut self) {
        let mut guard = self.sem.in_use.lock().expect("decode sem lock");
        *guard = guard.saturating_sub(self.bytes);
        self.sem.cv.notify_all();
    }
}

impl DecodeByteSemaphore {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1024),
            in_use: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    pub fn acquire(&self, bytes: usize) -> Result<DecodeBytePermit<'_>, String> {
        if bytes > self.max_bytes {
            return Err(format!(
                "estimated image decode allocation {bytes} B exceeds semaphore cap {} B",
                self.max_bytes
            ));
        }
        let mut guard = self.in_use.lock().expect("decode sem lock");
        while *guard + bytes > self.max_bytes {
            guard = self.cv.wait(guard).expect("decode sem condvar");
        }
        *guard += bytes;
        Ok(DecodeBytePermit { sem: self, bytes })
    }

    pub fn current_in_use(&self) -> usize {
        *self.in_use.lock().expect("decode sem lock")
    }
}

/// Tracks per-message cumulative remote image transfer & decode quotas.
#[derive(Debug, Default)]
pub struct DocumentRemoteBudget {
    pub requests: usize,
    pub download_bytes: usize,
    pub decoded_pixels: u64,
}

impl DocumentRemoteBudget {
    pub fn reserve_request(&mut self) -> Result<(), String> {
        if self.requests >= MAX_DOC_REQUESTS {
            return Err(format!(
                "document remote request limit ({MAX_DOC_REQUESTS}) exceeded"
            ));
        }
        self.requests += 1;
        Ok(())
    }

    pub fn record_download(&mut self, bytes: usize) -> Result<(), String> {
        if bytes > MAX_SINGLE_IMAGE_BYTES {
            return Err(format!(
                "single image {bytes} B exceeds {} B quota",
                MAX_SINGLE_IMAGE_BYTES
            ));
        }
        if self.download_bytes.saturating_add(bytes) > MAX_DOC_DOWNLOAD_BYTES {
            return Err(format!(
                "document remote download budget ({MAX_DOC_DOWNLOAD_BYTES} B) exceeded"
            ));
        }
        self.download_bytes += bytes;
        Ok(())
    }

    pub fn record_decoded_pixels(&mut self, pixels: u64) -> Result<(), String> {
        if self.decoded_pixels.saturating_add(pixels) > MAX_DOC_DECODED_PIXELS {
            return Err(format!(
                "document decoded pixel budget ({MAX_DOC_DECODED_PIXELS} px) exceeded"
            ));
        }
        self.decoded_pixels += pixels;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct RemoteFetchSummary {
    pub resolved_data_uris: HashMap<String, String>,
    pub fetched_count: usize,
    pub blocked_count: usize,
    pub notes: Vec<String>,
    pub failed_reasons: HashMap<String, String>,
}

/// Checks whether a given remote URL is authorized by composite whitelist rules.
pub fn is_url_whitelisted_for_sender(
    db: &MailDatabase,
    sender_keys: &[&str],
    raw_url: &str,
) -> Result<bool, String> {
    let origin = extract_origin(raw_url)?;
    for key in sender_keys {
        if db.is_remote_origin_allowed(key, &origin)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolves `host:port` honoring the active transport/DNS config, rejects every
/// private/loopback/reserved IP (unless `allow_test_loopback`), and returns ALL
/// validated pinned `SocketAddr`s for anti-TOCTOU / dual-stack fallback dialing.
pub(crate) fn resolve_and_validate_public_addrs(
    host: &str,
    port: u16,
    allow_test_loopback: bool,
    timeout: Duration,
    transport: &crate::network::NetworkTransportConfig,
) -> Result<Vec<SocketAddr>, String> {
    let resolved: Vec<SocketAddr> =
        crate::network::resolve_host_ips_with_transport(host, port, timeout, transport)?;
    if resolved.is_empty() {
        return Err(format!("DNS returned no records for `{host}`"));
    }
    for addr in &resolved {
        let ip = addr.ip();
        if is_forbidden_ip(ip) {
            if allow_test_loopback && ip.is_loopback() {
                continue;
            }
            return Err(format!(
                "SSRF/TOCTOU guard blocked forbidden IP `{ip}` resolved for `{host}`"
            ));
        }
    }
    Ok(resolved)
}

#[cfg(feature = "remote-content")]
mod enabled {
    use super::*;
    use crate::tls::StrictTlsConnector;
    use base64::Engine as _;
    use flate2::read::{GzDecoder, ZlibDecoder};
    use image::ImageFormat;
    use std::io::{Cursor, Read, Write};
    use std::net::TcpStream;
    use std::time::Instant;

    const MAX_SVG_BYTES: usize = 256 * 1024;
    const MAX_SVG_RENDER_DIM: u32 = 1024;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PassiveBitmapKind {
        Png,
        Jpeg,
        Gif,
        Webp,
        Ico,
        Bmp,
        Svg,
    }

    fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
        bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
    }

    fn is_likely_svg_text(bytes: &[u8]) -> bool {
        let head = strip_utf8_bom(bytes);
        let head_trim = std::str::from_utf8(&head[..head.len().min(512)])
            .unwrap_or("")
            .trim_start()
            .to_ascii_lowercase();
        head_trim.starts_with("<svg")
            || (head_trim.starts_with("<?xml") && head_trim.contains("<svg"))
    }

    /// Scans SVG text strictly before handing it to `usvg`, rejecting active content,
    /// entity expansion, `<foreignObject>`, inline event handlers, and external URLs.
    fn validate_static_svg_source(bytes: &[u8]) -> Result<&str, String> {
        if bytes.len() > MAX_SVG_BYTES {
            return Err(format!("remote SVG exceeds {} KiB limit", MAX_SVG_BYTES / 1024));
        }
        let text = std::str::from_utf8(strip_utf8_bom(bytes))
            .map_err(|_| "remote SVG is not valid UTF-8".to_owned())?;
        let lower = text.to_ascii_lowercase();
        // Allow standard XML SVG namespace declarations while blocking every other external ref.
        let scrubbed = lower
            .replace("http://www.w3.org/2000/svg", "")
            .replace("https://www.w3.org/2000/svg", "")
            .replace("http://www.w3.org/1999/xlink", "")
            .replace("https://www.w3.org/1999/xlink", "")
            .replace("http://www.w3.org/2000/xmlns/", "")
            .replace("http://www.w3.org/xml/1998/namespace", "");
        for banned in [
            "<!doctype",
            "<!entity",
            "<script",
            "<foreignobject",
            "<iframe",
            "<object",
            "<embed",
            "javascript:",
            "vbscript:",
            "@import",
            "http://",
            "https://",
            "file://",
            "data:image/svg",
            "data:text/html",
        ] {
            if scrubbed.contains(banned) {
                return Err(format!("remote SVG rejected forbidden token `{banned}`"));
            }
        }
        // Reject inline DOM event attributes such as `onload=`, `onerror=`, `onclick=`.
        let sb = scrubbed.as_bytes();
        let mut i = 0usize;
        while i + 3 < sb.len() {
            if (sb[i].is_ascii_whitespace() || matches!(sb[i], b'<' | b'/' | b'"' | b'\''))
                && sb[i + 1] == b'o'
                && sb[i + 2] == b'n'
                && sb[i + 3].is_ascii_alphabetic()
            {
                let mut j = i + 3;
                while j < sb.len() && sb[j].is_ascii_alphabetic() {
                    j += 1;
                }
                while j < sb.len() && sb[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < sb.len() && sb[j] == b'=' {
                    return Err("remote SVG rejected inline event handler attribute".to_owned());
                }
            }
            i += 1;
        }
        if !scrubbed.contains("<svg") {
            return Err("remote payload missing <svg root element".to_owned());
        }
        Ok(text)
    }

    fn format_magic_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(8);
        for b in bytes.iter().take(4) {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02X}");
        }
        out
    }

    fn maybe_decompress_image_payload<'a>(
        bytes: &'a [u8],
        content_encoding: Option<&str>,
    ) -> Result<std::borrow::Cow<'a, [u8]>, String> {
        let enc = content_encoding.unwrap_or("").trim().to_ascii_lowercase();
        let is_gzip = enc.contains("gzip")
            || enc.contains("x-gzip")
            || bytes.starts_with(&[0x1F, 0x8B, 0x08]);
        let is_deflate = !is_gzip && enc.contains("deflate");
        if is_gzip {
            let dec = GzDecoder::new(bytes);
            let mut out = Vec::new();
            dec.take((MAX_SINGLE_IMAGE_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| format!("gzip image decompression failed: {e}"))?;
            if out.len() > MAX_SINGLE_IMAGE_BYTES {
                return Err("decompressed gzip image exceeded 10 MiB limit".to_owned());
            }
            return Ok(std::borrow::Cow::Owned(out));
        }
        if is_deflate {
            let dec = ZlibDecoder::new(bytes);
            let mut out = Vec::new();
            dec.take((MAX_SINGLE_IMAGE_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| format!("deflate image decompression failed: {e}"))?;
            if out.len() > MAX_SINGLE_IMAGE_BYTES {
                return Err("decompressed deflate image exceeded 10 MiB limit".to_owned());
            }
            return Ok(std::borrow::Cow::Owned(out));
        }
        Ok(std::borrow::Cow::Borrowed(bytes))
    }

    /// Verifies passive bitmap magic bytes; explicitly rejects HTML and unknown formats.
    /// Safe SVG payloads are handled separately via `decode_image_with_meta` (zero-egress CDR).
    pub fn detect_passive_bitmap_magic(bytes: &[u8]) -> Result<PassiveBitmapKind, String> {
        if bytes.len() < 4 {
            return Err("remote image payload too short".to_owned());
        }
        let head = strip_utf8_bom(bytes);
        let head_trim = std::str::from_utf8(&head[..head.len().min(64)])
            .unwrap_or("")
            .trim_start()
            .to_ascii_lowercase();
        if head_trim.starts_with("<!doctype") || head_trim.starts_with("<html") {
            return Err("remote HTML payload rejected by passive bitmap filter".to_owned());
        }
        if head_trim.starts_with("<svg") || head_trim.starts_with("<?xml") {
            return Err("remote SVG/HTML payload rejected by passive bitmap filter".to_owned());
        }
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Ok(PassiveBitmapKind::Png);
        }
        if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return Ok(PassiveBitmapKind::Jpeg);
        }
        if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
            return Ok(PassiveBitmapKind::Gif);
        }
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            return Ok(PassiveBitmapKind::Webp);
        }
        if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
            return Ok(PassiveBitmapKind::Ico);
        }
        if bytes.starts_with(b"BM") && bytes.len() >= 26 {
            return Ok(PassiveBitmapKind::Bmp);
        }
        Err("unsupported or non-bitmap remote payload magic bytes".to_owned())
    }

    fn rasterize_safe_svg_to_rgba(
        bytes: &[u8],
        sem: &DecodeByteSemaphore,
    ) -> Result<image::RgbaImage, String> {
        let svg_text = validate_static_svg_source(bytes)?;
        let opts = resvg::usvg::Options {
            resources_dir: None,
            image_href_resolver: resvg::usvg::ImageHrefResolver {
                resolve_data: Box::new(|_, _, _| None),
                resolve_string: Box::new(|_, _| None),
            },
            ..resvg::usvg::Options::default()
        };
        let tree = resvg::usvg::Tree::from_str(svg_text, &opts)
            .map_err(|e| format!("SVG vector parse failed: {e}"))?;
        let raw_size = tree.size();
        let src_w = raw_size.width().max(1.0);
        let src_h = raw_size.height().max(1.0);
        if !src_w.is_finite() || !src_h.is_finite() {
            return Err("SVG declared non-finite dimensions".to_owned());
        }
        let max_dim = src_w.max(src_h);
        let scale = if max_dim > (MAX_SVG_RENDER_DIM as f32) {
            (MAX_SVG_RENDER_DIM as f32) / max_dim
        } else {
            1.0
        };
        let out_w = ((src_w * scale).ceil() as u32).clamp(1, MAX_SVG_RENDER_DIM);
        let out_h = ((src_h * scale).ceil() as u32).clamp(1, MAX_SVG_RENDER_DIM);
        let est_bytes = (out_w as usize)
            .saturating_mul(out_h as usize)
            .saturating_mul(4);
        let _permit = sem.acquire(est_bytes)?;
        let mut pixmap = resvg::tiny_skia::Pixmap::new(out_w, out_h)
            .ok_or_else(|| "allocate SVG raster pixmap failed".to_owned())?;
        let transform = resvg::tiny_skia::Transform::from_scale(scale, scale);
        resvg::render(&tree, transform, &mut pixmap.as_mut());
        // Convert premultiplied RGBA from tiny-skia to straight RGBA for `image::RgbaImage`.
        let mut rgba = pixmap.take();
        for px in rgba.chunks_exact_mut(4) {
            let a = px[3];
            if a > 0 && a < 255 {
                let af = 255.0 / f32::from(a);
                px[0] = (f32::from(px[0]) * af).round().min(255.0) as u8;
                px[1] = (f32::from(px[1]) * af).round().min(255.0) as u8;
                px[2] = (f32::from(px[2]) * af).round().min(255.0) as u8;
            }
        }
        image::RgbaImage::from_raw(out_w, out_h, rgba)
            .ok_or_else(|| "SVG raster buffer dimension mismatch".to_owned())
    }

    #[derive(Debug, Clone)]
    pub struct DecodedSafeBitmap {
        pub width: u32,
        pub height: u32,
        pub png_data_uri: String,
    }

    /// Decodes a validated passive bitmap enforcing dual-tier quotas, JPEG IDCT downsampling,
    /// and the global `DecodeByteSemaphore`, outputting a clean PNG Data URI.
    pub fn decode_image_with_dual_quotas(
        bytes: &[u8],
        sem: &DecodeByteSemaphore,
    ) -> Result<DecodedSafeBitmap, String> {
        let kind = detect_passive_bitmap_magic(bytes)?;
        let rgba_img = match kind {
            PassiveBitmapKind::Jpeg => decode_jpeg_with_idct(bytes, sem)?,
            PassiveBitmapKind::Svg => rasterize_safe_svg_to_rgba(bytes, sem)?,
            PassiveBitmapKind::Png
            | PassiveBitmapKind::Gif
            | PassiveBitmapKind::Webp
            | PassiveBitmapKind::Ico
            | PassiveBitmapKind::Bmp => decode_standard_raster(bytes, kind, sem)?,
        };

        let (w, h) = rgba_img.dimensions();
        let mut png_bytes = Vec::new();
        rgba_img
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .map_err(|e| format!("re-encode safe PNG failed: {e}"))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
        Ok(DecodedSafeBitmap {
            width: w,
            height: h,
            png_data_uri: format!("data:image/png;base64,{b64}"),
        })
    }

    /// Decodes a fetched remote image payload using HTTP framing metadata:
    /// transparently decompresses bounded `gzip`/`deflate`, converts safe static SVG
    /// vectors to PNG via `resvg`, and includes non-sensitive diagnostics on rejection.
    pub fn decode_image_with_meta(
        raw_bytes: &[u8],
        content_type: Option<&str>,
        content_encoding: Option<&str>,
        sem: &DecodeByteSemaphore,
    ) -> Result<DecodedSafeBitmap, String> {
        let payload = maybe_decompress_image_payload(raw_bytes, content_encoding)?;
        let ct_lower = content_type.unwrap_or("").trim().to_ascii_lowercase();
        let is_svg_ct = ct_lower.contains("image/svg");
        let rgba_img = if is_svg_ct || is_likely_svg_text(&payload) {
            rasterize_safe_svg_to_rgba(&payload, sem)?
        } else {
            match detect_passive_bitmap_magic(&payload) {
                Ok(PassiveBitmapKind::Jpeg) => decode_jpeg_with_idct(&payload, sem)?,
                Ok(PassiveBitmapKind::Svg) => rasterize_safe_svg_to_rgba(&payload, sem)?,
                Ok(kind) => decode_standard_raster(&payload, kind, sem)?,
                Err(err) => {
                    let ct_diag = if ct_lower.is_empty() {
                        "none"
                    } else {
                        ct_lower.split(';').next().unwrap_or("none").trim()
                    };
                    let ce_diag = content_encoding
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("none");
                    let magic = format_magic_hex(&payload);
                    return Err(format!("{err} (ct={ct_diag} ce={ce_diag} magic={magic})"));
                }
            }
        };
        let (w, h) = rgba_img.dimensions();
        let mut png_bytes = Vec::new();
        rgba_img
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .map_err(|e| format!("re-encode safe PNG failed: {e}"))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
        Ok(DecodedSafeBitmap {
            width: w,
            height: h,
            png_data_uri: format!("data:image/png;base64,{b64}"),
        })
    }

    fn decode_jpeg_with_idct(
        bytes: &[u8],
        sem: &DecodeByteSemaphore,
    ) -> Result<image::RgbaImage, String> {
        let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(bytes));
        decoder
            .read_info()
            .map_err(|e| format!("JPEG header read failed: {e}"))?;
        let info = decoder
            .info()
            .ok_or_else(|| "JPEG missing frame info".to_owned())?;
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
                "JPEG dimensions {src_w}x{src_h} exceed 16384/64MP quota"
            ));
        }

        // Compute target IDCT scale factor (1/1, 1/2, 1/4, 1/8) so output fits <= 4096 & <= 4 MP.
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
        let (out_w, out_h) = if div > 1 {
            decoder
                .scale(target_w, target_h)
                .map_err(|e| format!("JPEG IDCT scale failed: {e}"))?
        } else {
            (info.width, info.height)
        };

        let est_bytes = usize::from(out_w)
            .saturating_mul(usize::from(out_h))
            .saturating_mul(4);
        let _permit = sem.acquire(est_bytes)?;
        let pixels = decoder
            .decode()
            .map_err(|e| format!("JPEG IDCT decode failed: {e}"))?;
        let final_info = decoder
            .info()
            .ok_or_else(|| "JPEG missing decoded info".to_owned())?;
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
        let img = image::RgbaImage::from_raw(w, h, rgba)
            .ok_or_else(|| "JPEG decoded buffer dimension mismatch".to_owned())?;
        Ok(clamp_output_image(img))
    }

    fn decode_standard_raster(
        bytes: &[u8],
        kind: PassiveBitmapKind,
        sem: &DecodeByteSemaphore,
    ) -> Result<image::RgbaImage, String> {
        let fmt = match kind {
            PassiveBitmapKind::Png => ImageFormat::Png,
            PassiveBitmapKind::Gif => ImageFormat::Gif,
            PassiveBitmapKind::Webp => ImageFormat::WebP,
            PassiveBitmapKind::Ico => ImageFormat::Ico,
            PassiveBitmapKind::Bmp => ImageFormat::Bmp,
            PassiveBitmapKind::Jpeg | PassiveBitmapKind::Svg => unreachable!(),
        };
        let mut reader = image::ImageReader::with_format(Cursor::new(bytes), fmt);
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(STD_RASTER_MAX_DIM);
        limits.max_image_height = Some(STD_RASTER_MAX_DIM);
        limits.max_alloc = Some(GLOBAL_DECODE_BYTE_BUDGET as u64);
        reader.limits(limits);

        let (src_w, src_h) = reader
            .into_dimensions()
            .map_err(|e| format!("read raster dimensions failed: {e}"))?;
        let src_px = u64::from(src_w) * u64::from(src_h);
        if src_w == 0
            || src_h == 0
            || src_w > STD_RASTER_MAX_DIM
            || src_h > STD_RASTER_MAX_DIM
            || src_px > STD_RASTER_MAX_SRC_PIXELS
        {
            return Err(format!(
                "raster image {src_w}x{src_h} exceeds 4096/8MP standard quota"
            ));
        }

        let est_bytes = (src_px as usize).saturating_mul(4);
        let _permit = sem.acquire(est_bytes)?;

        let mut reader2 = image::ImageReader::with_format(Cursor::new(bytes), fmt);
        let mut limits2 = image::Limits::default();
        limits2.max_image_width = Some(STD_RASTER_MAX_DIM);
        limits2.max_image_height = Some(STD_RASTER_MAX_DIM);
        limits2.max_alloc = Some(GLOBAL_DECODE_BYTE_BUDGET as u64);
        reader2.limits(limits2);

        let dyn_img = reader2
            .decode()
            .map_err(|e| format!("raster decode failed: {e}"))?;
        Ok(clamp_output_image(dyn_img.to_rgba8()))
    }

    fn clamp_output_image(img: image::RgbaImage) -> image::RgbaImage {
        let (w, h) = img.dimensions();
        let px_ratio = if u64::from(w) * u64::from(h) > TARGET_MAX_OUTPUT_PIXELS {
            ((TARGET_MAX_OUTPUT_PIXELS as f64) / (f64::from(w) * f64::from(h))).sqrt()
        } else {
            1.0
        };
        let max_dim = w.max(h);
        let dim_ratio = if max_dim > TARGET_MAX_OUTPUT_DIM {
            f64::from(TARGET_MAX_OUTPUT_DIM) / f64::from(max_dim)
        } else {
            1.0
        };
        let ratio = px_ratio.min(dim_ratio);
        if ratio >= 1.0 {
            return img;
        }
        let nw = ((f64::from(w) * ratio).floor() as u32).max(1);
        let nh = ((f64::from(h) * ratio).floor() as u32).max(1);
        image::imageops::resize(&img, nw, nh, image::imageops::FilterType::Triangle)
    }

    /// Fetches a batch of authorized remote image URLs under anti-TOCTOU IP pinning,
    /// dual-tier quotas, global decode semaphore, and mandatory `outbound_ledger` logging.
    pub fn fetch_remote_images_for_message(
        db: &MailDatabase,
        connector: &StrictTlsConnector,
        sem: &DecodeByteSemaphore,
        urls: &[String],
        now_ms: i64,
    ) -> RemoteFetchSummary {
        fetch_remote_images_internal(db, connector, sem, urls, now_ms, false, None)
    }

    pub(crate) fn fetch_remote_images_for_message_with_policy(
        db: &MailDatabase,
        connector: &StrictTlsConnector,
        sem: &DecodeByteSemaphore,
        urls: &[String],
        policy: &EnterprisePolicy,
        now_ms: i64,
    ) -> RemoteFetchSummary {
        fetch_remote_images_internal(db, connector, sem, urls, now_ms, false, Some(policy))
    }

    #[cfg(test)]
    pub(crate) fn fetch_remote_images_for_test_loopback(
        db: &MailDatabase,
        connector: &StrictTlsConnector,
        sem: &DecodeByteSemaphore,
        urls: &[String],
        now_ms: i64,
    ) -> RemoteFetchSummary {
        fetch_remote_images_internal(db, connector, sem, urls, now_ms, true, None)
    }

    fn fetch_remote_images_internal(
        db: &MailDatabase,
        connector: &StrictTlsConnector,
        sem: &DecodeByteSemaphore,
        urls: &[String],
        now_ms: i64,
        allow_test_loopback: bool,
        policy: Option<&EnterprisePolicy>,
    ) -> RemoteFetchSummary {
        let mut budget = DocumentRemoteBudget::default();
        let mut resolved = HashMap::new();
        let mut fetched_count = 0usize;
        let mut blocked_count = 0usize;
        let mut notes = Vec::new();
        let mut failed_reasons = HashMap::new();

        for raw_url in urls {
            let host_for_log = Url::parse(raw_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_else(|| "invalid-url".to_owned());
            if let Err(err) = budget.reserve_request() {
                blocked_count += 1;
                failed_reasons.insert(raw_url.clone(), err.clone());
                notes.push(err.clone());
                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_ms,
                    category: EgressCategory::RemoteImageProxy,
                    target_host: host_for_log,
                    reason: format!("Blocked by request budget: {err}"),
                    bytes_sent: 0,
                    allowed: false,
                });
                break;
            }

            match fetch_single_pinned(connector, raw_url, allow_test_loopback, policy) {
                Ok(fetched) => {
                    let body = fetched.body;
                    let sent_bytes = fetched.bytes_sent;
                    let final_host = fetched.final_host;
                    let dl_res = budget.record_download(body.len());
                    if let Err(err) = dl_res {
                        blocked_count += 1;
                        failed_reasons.insert(raw_url.clone(), err.clone());
                        notes.push(format!("{final_host}: {err}"));
                        let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                            id: 0,
                            timestamp_ms: now_ms,
                            category: EgressCategory::RemoteImageProxy,
                            target_host: final_host,
                            reason: format!("Blocked over-budget download: {err}"),
                            bytes_sent: sent_bytes,
                            allowed: false,
                        });
                        continue;
                    }
                    match decode_image_with_meta(
                        &body,
                        fetched.content_type.as_deref(),
                        fetched.content_encoding.as_deref(),
                        sem,
                    ) {
                        Ok(decoded) => {
                            let px = u64::from(decoded.width) * u64::from(decoded.height);
                            if let Err(err) = budget.record_decoded_pixels(px) {
                                blocked_count += 1;
                                failed_reasons.insert(raw_url.clone(), err.clone());
                                notes.push(format!("{final_host}: {err}"));
                                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                                    id: 0,
                                    timestamp_ms: now_ms,
                                    category: EgressCategory::RemoteImageProxy,
                                    target_host: final_host,
                                    reason: format!("Blocked pixel budget: {err}"),
                                    bytes_sent: sent_bytes,
                                    allowed: false,
                                });
                                continue;
                            }
                            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                                id: 0,
                                timestamp_ms: now_ms,
                                category: EgressCategory::RemoteImageProxy,
                                target_host: final_host,
                                reason: format!(
                                    "Remote image decoded ({}x{}, {} B)",
                                    decoded.width,
                                    decoded.height,
                                    body.len()
                                ),
                                bytes_sent: sent_bytes,
                                allowed: true,
                            });
                            resolved.insert(raw_url.clone(), decoded.png_data_uri);
                            fetched_count += 1;
                        }
                        Err(err) => {
                            blocked_count += 1;
                            failed_reasons.insert(raw_url.clone(), err.clone());
                            notes.push(format!("{final_host}: {err}"));
                            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                                id: 0,
                                timestamp_ms: now_ms,
                                category: EgressCategory::RemoteImageProxy,
                                target_host: final_host,
                                reason: format!("Rejected image decode: {err}"),
                                bytes_sent: sent_bytes,
                                allowed: false,
                            });
                        }
                    }
                }
                Err((err_host, sent_bytes, err)) => {
                    blocked_count += 1;
                    failed_reasons.insert(raw_url.clone(), err.clone());
                    notes.push(format!("{err_host}: {err}"));
                    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                        id: 0,
                        timestamp_ms: now_ms,
                        category: EgressCategory::RemoteImageProxy,
                        target_host: err_host,
                        reason: format!("Blocked by anti-TOCTOU proxy: {err}"),
                        bytes_sent: sent_bytes,
                        allowed: false,
                    });
                }
            }
        }

        RemoteFetchSummary {
            resolved_data_uris: resolved,
            fetched_count,
            blocked_count,
            notes,
            failed_reasons,
        }
    }

    struct FetchedImageResponse {
        body: Vec<u8>,
        bytes_sent: u64,
        final_host: String,
        content_type: Option<String>,
        content_encoding: Option<String>,
    }

    /// Executes a manual-redirect HTTP/1.1 GET with per-hop DNS pinning & strict IP validation.
    fn fetch_single_pinned(
        connector: &StrictTlsConnector,
        initial_url: &str,
        allow_test_loopback: bool,
        policy: Option<&EnterprisePolicy>,
    ) -> Result<FetchedImageResponse, (String, u64, String)> {
        let mut current = Url::parse(initial_url.trim())
            .map_err(|e| ("invalid-url".to_owned(), 0, format!("invalid image URL: {e}")))?;
        let started = Instant::now();
        let mut total_sent = 0u64;
        let mut last_host = current
            .host_str()
            .unwrap_or("invalid-url")
            .to_owned();

        for hop in 0..=MAX_REDIRECTS {
            if started.elapsed() >= TOTAL_DOWNLOAD_TIMEOUT {
                return Err((
                    last_host,
                    total_sent,
                    "remote image total download timeout (10s) exceeded".to_owned(),
                ));
            }
            let scheme = current.scheme().to_ascii_lowercase();
            if scheme != "https" && scheme != "http" {
                return Err((
                    last_host,
                    total_sent,
                    format!("disallowed image scheme `{scheme}`"),
                ));
            }
            let host = current
                .host_str()
                .ok_or_else(|| (last_host.clone(), total_sent, "remote image URL missing host".to_owned()))?
                .to_owned();
            last_host = host.clone();
            if let Some(pol) = policy {
                if !pol.is_egress_host_allowed(&host) {
                    return Err((
                        host.clone(),
                        total_sent,
                        format!("EnterprisePolicy blocked redirect/target host `{host}`"),
                    ));
                }
            }
            validate_hostname_not_internal(&host, allow_test_loopback)
                .map_err(|e| (host.clone(), total_sent, e))?;
            let port = current
                .port_or_known_default()
                .ok_or_else(|| (host.clone(), total_sent, "missing default port".to_owned()))?;

            let transport = crate::network::global_network_transport();
            let use_proxy = transport.should_use_proxy_for(&host);
            let mut path = current.path().to_owned();
            if path.is_empty() {
                path.push('/');
            }
            if let Some(q) = current.query() {
                path.push('?');
                path.push_str(q);
            }
            let host_hdr = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
            {
                host.clone()
            } else {
                format!("{host}:{port}")
            };

            // Strip Cookie, Referer, Authorization, ETag/If-Modified-Since; no caching.
            // Include a fixed, non-fingerprinting User-Agent so CDNs do not reject with 403.
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Mozilla/5.0\r\nAccept: image/png,image/jpeg,image/webp,image/gif,image/x-icon,image/bmp,image/svg+xml;q=0.5\r\nAccept-Encoding: identity\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            );

            let remaining = TOTAL_DOWNLOAD_TIMEOUT
                .saturating_sub(started.elapsed())
                .max(Duration::from_millis(200));
            let limits = crate::http_wire::HttpReadLimits::new(MAX_SINGLE_IMAGE_BYTES, remaining);
            let parsed_resp = if use_proxy {
                let pinned_addrs = resolve_and_validate_public_addrs(
                    &host,
                    port,
                    allow_test_loopback,
                    CONNECT_TIMEOUT,
                    &transport,
                )
                .map_err(|e| (host.clone(), total_sent, e))?;
                let mut tcp_opt = None;
                let mut last_err = String::from("no validated address attempted");
                for addr in &pinned_addrs {
                    let pinned_ip_str = addr.ip().to_string();
                    match crate::network::connect_via_proxy(
                        &pinned_ip_str,
                        port,
                        CONNECT_TIMEOUT,
                        &transport,
                    ) {
                        Ok(s) => {
                            tcp_opt = Some(s);
                            break;
                        }
                        Err(e) => last_err = e,
                    }
                }
                let tcp = tcp_opt.ok_or_else(|| (host.clone(), total_sent, last_err))?;
                if scheme == "https" {
                    let mut tls = connector
                        .upgrade_starttls(tcp, &host, remaining)
                        .map_err(|e| (host.clone(), total_sent, e))?;
                    tls.write_all(req.as_bytes())
                        .and_then(|_| tls.flush())
                        .map_err(|e| (host.clone(), total_sent, format!("write proxied HTTPS image request failed: {e}")))?;
                    total_sent += req.len() as u64;
                    crate::http_wire::read_http_response(&mut tls, &limits)
                        .map_err(|e| (host.clone(), total_sent, e))?
                } else {
                    let mut tcp = tcp;
                    let _ = tcp.set_read_timeout(Some(remaining));
                    let _ = tcp.set_write_timeout(Some(remaining));
                    tcp.write_all(req.as_bytes())
                        .and_then(|_| tcp.flush())
                        .map_err(|e| (host.clone(), total_sent, format!("write proxied HTTP image request failed: {e}")))?;
                    total_sent += req.len() as u64;
                    crate::http_wire::read_http_response(&mut tcp, &limits)
                        .map_err(|e| (host.clone(), total_sent, e))?
                }
            } else {
                let pinned_addrs = resolve_and_validate_public_addrs(
                    &host,
                    port,
                    allow_test_loopback,
                    CONNECT_TIMEOUT,
                    &transport,
                )
                .map_err(|e| (host.clone(), total_sent, e))?;
                if scheme == "https" {
                    let mut tls_opt = None;
                    let mut last_err = String::from("no validated address attempted");
                    for &addr in &pinned_addrs {
                        match connector.connect_pinned_tls(addr, &host, CONNECT_TIMEOUT, remaining)
                        {
                            Ok(t) => {
                                tls_opt = Some(t);
                                break;
                            }
                            Err(e) => last_err = e,
                        }
                    }
                    let mut tls = tls_opt.ok_or_else(|| (host.clone(), total_sent, last_err))?;
                    tls.write_all(req.as_bytes())
                        .and_then(|_| tls.flush())
                        .map_err(|e| (host.clone(), total_sent, format!("write HTTPS image request failed: {e}")))?;
                    total_sent += req.len() as u64;
                    crate::http_wire::read_http_response(&mut tls, &limits)
                        .map_err(|e| (host.clone(), total_sent, e))?
                } else {
                    let mut tcp_opt = None;
                    let mut last_err = String::from("no validated address attempted");
                    for &addr in &pinned_addrs {
                        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                            Ok(t) => {
                                tcp_opt = Some(t);
                                break;
                            }
                            Err(e) => last_err = e.to_string(),
                        }
                    }
                    let mut tcp = tcp_opt.ok_or_else(|| {
                        (host.clone(), total_sent, format!("connect pinned HTTP `{host}` failed: {last_err}"))
                    })?;
                    let _ = tcp.set_read_timeout(Some(remaining));
                    let _ = tcp.set_write_timeout(Some(remaining));
                    tcp.write_all(req.as_bytes())
                        .and_then(|_| tcp.flush())
                        .map_err(|e| (host.clone(), total_sent, format!("write HTTP image request failed: {e}")))?;
                    total_sent += req.len() as u64;
                    crate::http_wire::read_http_response(&mut tcp, &limits)
                        .map_err(|e| (host.clone(), total_sent, e))?
                }
            };

            let status = parsed_resp.status;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop >= MAX_REDIRECTS {
                    return Err((
                        host,
                        total_sent,
                        format!("exceeded MAX_REDIRECTS ({MAX_REDIRECTS})"),
                    ));
                }
                let loc = parsed_resp.header("location").ok_or_else(|| {
                    (host.clone(), total_sent, "redirect response missing Location header".to_owned())
                })?;
                current = current.join(loc).map_err(|e| {
                    (host.clone(), total_sent, format!("invalid redirect Location `{loc}`: {e}"))
                })?;
                continue;
            }
            if status != 200 {
                return Err((host, total_sent, format!("remote image HTTP status {status}")));
            }
            if parsed_resp.body.len() > MAX_SINGLE_IMAGE_BYTES {
                return Err((
                    host,
                    total_sent,
                    "remote image body exceeded 10 MiB limit".to_owned(),
                ));
            }
            let content_type = parsed_resp.header("content-type").map(str::to_owned);
            let content_encoding = parsed_resp.header("content-encoding").map(str::to_owned);
            return Ok(FetchedImageResponse {
                body: parsed_resp.body,
                bytes_sent: total_sent,
                final_host: host,
                content_type,
                content_encoding,
            });
        }

        Err((last_host, total_sent, "remote image redirect loop aborted".to_owned()))
    }

    pub(crate) fn validate_hostname_not_internal(
        host: &str,
        allow_test_loopback: bool,
    ) -> Result<(), String> {
        let norm = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if norm.is_empty() {
            return Err("SSRF guard blocked empty host".to_owned());
        }
        if let Ok(ip) = norm.parse::<IpAddr>() {
            if is_forbidden_ip(ip) && !(allow_test_loopback && ip.is_loopback()) {
                return Err(format!(
                    "SSRF guard blocked literal private/forbidden IP `{ip}`"
                ));
            }
            return Ok(());
        }
        if norm == "localhost" && allow_test_loopback {
            return Ok(());
        }
        let blocked_suffix = norm == "localhost"
            || norm.ends_with(".localhost")
            || norm.ends_with(".local")
            || norm.ends_with(".internal")
            || norm.ends_with(".lan")
            || norm.ends_with(".home.arpa")
            || norm.ends_with(".localdomain");
        if blocked_suffix {
            return Err(format!(
                "SSRF guard blocked internal hostname `{host}`"
            ));
        }
        if !norm.contains('.') && !allow_test_loopback {
            return Err(format!(
                "SSRF guard blocked single-label hostname `{host}`"
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "remote-content")]
pub use enabled::{
    DecodedSafeBitmap, PassiveBitmapKind, decode_image_with_dual_quotas, decode_image_with_meta,
    detect_passive_bitmap_magic, fetch_remote_images_for_message,
};

#[cfg(not(feature = "remote-content"))]
pub fn fetch_remote_images_for_message(
    db: &MailDatabase,
    _connector: &crate::tls::StrictTlsConnector,
    _sem: &DecodeByteSemaphore,
    urls: &[String],
    now_ms: i64,
) -> RemoteFetchSummary {
    for raw in urls {
        let host = Url::parse(raw)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "disabled".to_owned());
        let _ = db.record_ledger_entry(&OutboundLedgerEntry {
            id: 0,
            timestamp_ms: now_ms,
            category: EgressCategory::RemoteImageProxy,
            target_host: host,
            reason: "Blocked: remote-content Cargo feature compiled out".to_owned(),
            bytes_sent: 0,
            allowed: false,
        });
    }
    let mut disabled_reasons = HashMap::new();
    for raw in urls {
        disabled_reasons.insert(
            raw.clone(),
            "remote-content feature is disabled at compile time".to_owned(),
        );
    }
    RemoteFetchSummary {
        resolved_data_uris: HashMap::new(),
        fetched_count: 0,
        blocked_count: urls.len(),
        notes: vec!["remote-content feature is disabled at compile time".to_owned()],
        failed_reasons: disabled_reasons,
    }
}

const TRACKING_QUERY_PARAMS: &[&str] = &[
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "igshid", "yclid", "_hsenc",
    "_hsmi", "mkt_tok", "vero_id",
];

/// Strips common marketing/tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.)
/// from an HTTP(S) URL while keeping business query parameters intact.
pub fn scrub_tracking_query_params(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url.trim()) else {
        return raw_url.to_owned();
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !lower.starts_with("utm_")
                && !TRACKING_QUERY_PARAMS.iter().any(|&t| t == lower)
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.is_empty() {
        parsed.set_query(None);
    } else {
        let mut ser = parsed.query_pairs_mut();
        ser.clear();
        for (k, v) in &pairs {
            ser.append_pair(k, v);
        }
        drop(ser);
    }
    parsed.to_string()
}

/// Fetches authorized remote images after enforcing `EnterprisePolicy` locks/allowlists
/// and scrubbing tracking query parameters from each URL before hitting the wire.
pub fn fetch_remote_images_with_policy(
    db: &MailDatabase,
    connector: &crate::tls::StrictTlsConnector,
    sem: &DecodeByteSemaphore,
    urls: &[String],
    policy: &EnterprisePolicy,
    now_ms: i64,
) -> RemoteFetchSummary {
    if policy.lock_remote_content_blocked {
        let mut failed_reasons = HashMap::new();
        for raw in urls {
            let host = Url::parse(raw)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_else(|| "policy-locked".to_owned());
            failed_reasons.insert(
                raw.clone(),
                "EnterprisePolicy locked remote image loading".to_owned(),
            );
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::RemoteImageProxy,
                target_host: host,
                reason: "Blocked by EnterprisePolicy lock_remote_content_blocked".to_owned(),
                bytes_sent: 0,
                allowed: false,
            });
        }
        return RemoteFetchSummary {
            resolved_data_uris: HashMap::new(),
            fetched_count: 0,
            blocked_count: urls.len(),
            notes: vec!["EnterprisePolicy locked remote image loading".to_owned()],
            failed_reasons,
        };
    }

    let mut allowed_pairs: Vec<(String, String)> = Vec::new();
    let mut blocked_count = 0usize;
    let mut notes = Vec::new();
    let mut policy_failed = HashMap::new();
    for raw in urls {
        let scrubbed = scrub_tracking_query_params(raw);
        let host = Url::parse(&scrubbed)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
        if !policy.is_egress_host_allowed(&host) {
            blocked_count += 1;
            let reason = format!("EnterprisePolicy blocked host `{host}`");
            policy_failed.insert(raw.clone(), reason.clone());
            notes.push(reason);
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::RemoteImageProxy,
                target_host: host,
                reason: "Blocked by EnterprisePolicy allowed_egress_domains".to_owned(),
                bytes_sent: 0,
                allowed: false,
            });
        } else {
            allowed_pairs.push((raw.clone(), scrubbed));
        }
    }

    let scrubbed_urls: Vec<String> = allowed_pairs.iter().map(|(_, s)| s.clone()).collect();
    #[cfg(feature = "remote-content")]
    let summary =
        enabled::fetch_remote_images_for_message_with_policy(db, connector, sem, &scrubbed_urls, policy, now_ms);
    #[cfg(not(feature = "remote-content"))]
    let summary = fetch_remote_images_for_message(db, connector, sem, &scrubbed_urls, now_ms);
    let mut remapped = HashMap::new();
    let mut remapped_failed = policy_failed;
    for (orig, scrubbed) in allowed_pairs {
        if let Some(val) = summary.resolved_data_uris.get(&scrubbed).cloned() {
            remapped.insert(orig, val);
        } else if let Some(err) = summary.failed_reasons.get(&scrubbed).cloned() {
            remapped_failed.insert(orig, err);
        }
    }
    let mut all_notes = summary.notes;
    all_notes.extend(notes);
    RemoteFetchSummary {
        resolved_data_uris: remapped,
        fetched_count: summary.fetched_count,
        blocked_count: summary.blocked_count + blocked_count,
        notes: all_notes,
        failed_reasons: remapped_failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_private_metadata_cgnat_and_ipv4_mapped_ipv6() {
        for bad in [
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::127.0.0.1",
            "::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "2002:7f00:0001::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(is_forbidden_ip(ip), "must reject {bad}");
        }
        let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(!is_forbidden_ip(pub_ip));
        #[cfg(feature = "remote-content")]
        {
            assert!(enabled::validate_hostname_not_internal("foo.localhost", false).is_err());
            assert!(enabled::validate_hostname_not_internal("metadata.internal", false).is_err());
            assert!(enabled::validate_hostname_not_internal("intranet", false).is_err());
            assert!(enabled::validate_hostname_not_internal("printer.local", false).is_err());
            assert!(enabled::validate_hostname_not_internal("cdn.example.com", false).is_ok());
        }
    }

    #[test]
    fn composite_whitelist_flags_shared_cdn_and_forbids_bare_origin() {
        assert!(build_composite_whitelist_rule("", "https://cdn.example.com/a.png", 1).is_err());
        assert!(build_composite_whitelist_rule("*", "https://cdn.example.com/a.png", 1).is_err());

        let cdn_rule = build_composite_whitelist_rule(
            "alerts@corp.invalid",
            "https://d123.cloudfront.net/pixel.png",
            100,
        )
        .expect("valid composite rule");
        assert!(cdn_rule.is_shared_cdn);
        assert_eq!(cdn_rule.resource_origin, "https://d123.cloudfront.net");
    }

    #[cfg(feature = "remote-content")]
    #[test]
    fn rejects_remote_svg_scales_large_jpeg_idct_and_enforces_60_image_semaphore() {
        use std::io::{Cursor, Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // 1. SVG payload rejected by passive bitmap filter.
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
        assert!(detect_passive_bitmap_magic(svg).is_err());

        // 2. Encode a real 128x128 PNG and a high-res 4800x4800 (>4096) JPEG to test IDCT scaling!
        let mut small_png = Vec::new();
        image::RgbaImage::from_pixel(32, 32, image::Rgba([20, 100, 220, 255]))
            .write_to(&mut Cursor::new(&mut small_png), image::ImageFormat::Png)
            .unwrap();

        let mut big_jpg = Vec::new();
        image::RgbImage::from_pixel(4800, 4800, image::Rgb([120, 140, 160]))
            .write_to(&mut Cursor::new(&mut big_jpg), image::ImageFormat::Jpeg)
            .unwrap();

        let sem = DecodeByteSemaphore::new(64 * 1024 * 1024);
        let decoded_big = decode_image_with_dual_quotas(&big_jpg, &sem).expect("IDCT scaled JPEG");
        assert!(decoded_big.width <= STD_RASTER_MAX_DIM);
        assert!(decoded_big.height <= STD_RASTER_MAX_DIM);
        assert!(u64::from(decoded_big.width) * u64::from(decoded_big.height) <= TARGET_MAX_OUTPUT_PIXELS);
        assert_eq!(sem.current_in_use(), 0);

        // 3. Real local mock server: verify 60 concurrent/batch images + SSRF loopback refusal in prod mode!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let png_bg = small_png.clone();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok((mut sock, _)) = listener.accept() {
                    let _ = sock.set_nonblocking(false);
                    let mut req = [0u8; 1024];
                    let _ = sock.read(&mut req);
                    let req_s = String::from_utf8_lossy(&req);
                    assert!(
                        req_s.contains("User-Agent: Mozilla/5.0\r\n"),
                        "missing fixed User-Agent in proxy request: {req_s}"
                    );
                    assert!(
                        !req_s.to_ascii_lowercase().contains("cookie:")
                            && !req_s.to_ascii_lowercase().contains("referer:"),
                        "proxy must strip Cookie/Referer: {req_s}"
                    );
                    if req_s.contains("/redirect-priv") {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes());
                    } else if req_s.starts_with("GET /svg ") {
                        let body = b"<svg><script>alert(1)</script></svg>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.write_all(body);
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            png_bg.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.write_all(&png_bg);
                    }
                    let _ = sock.flush();
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("tmail-p3-proxy-{}", uuid::Uuid::new_v4()));
        let key = mail_storage::crypto::SecretKey::random().unwrap();
        let db = MailDatabase::open_encrypted(&dir.join("tmail.db"), &key).unwrap();
        let conn = crate::tls::StrictTlsConnector::new_without_session_resumption().unwrap();

        // Production mode MUST block 127.0.0.1 outright!
        let prod_blocked = fetch_remote_images_for_message(
            &db,
            &conn,
            &sem,
            &[format!("http://127.0.0.1:{port}/img.png")],
            100,
        );
        assert_eq!(prod_blocked.fetched_count, 0);
        assert_eq!(prod_blocked.blocked_count, 1);

        // Test loopback mode: verify 60 valid images succeed, while redirect-to-metadata & SVG are blocked!
        let mut batch: Vec<String> = (0..60)
            .map(|i| format!("http://127.0.0.1:{port}/img-{i}.png"))
            .collect();
        batch.push(format!("http://127.0.0.1:{port}/redirect-priv"));
        batch.push(format!("http://127.0.0.1:{port}/svg"));

        let summary = enabled::fetch_remote_images_for_test_loopback(&db, &conn, &sem, &batch, 200);
        assert_eq!(
            summary.fetched_count, 60,
            "notes={:?} failed={:?}",
            summary.notes, summary.failed_reasons
        );
        assert_eq!(summary.blocked_count, 2);
        assert_eq!(sem.current_in_use(), 0);
        let ledger = db.recent_ledger_entries(100).unwrap();
        assert!(ledger.iter().any(|e| e.category == EgressCategory::RemoteImageProxy && !e.allowed));

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tracking_scrubber_and_enterprise_policy_enforce_remote_locks() {
        let scrubbed = scrub_tracking_query_params(
            "https://cdn.corp.invalid/img.png?utm_source=news&id=42&fbclid=xyz",
        );
        assert_eq!(scrubbed, "https://cdn.corp.invalid/img.png?id=42");

        let dir = std::env::temp_dir().join(format!("tmail-pol-proxy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = MailDatabase::open_encrypted(
            &dir.join("mail.db"),
            &mail_storage::crypto::SecretKey::random().unwrap(),
        )
        .unwrap();
        let sem = DecodeByteSemaphore::new(GLOBAL_DECODE_BYTE_BUDGET);
        let conn = crate::tls::StrictTlsConnector::new().unwrap();
        let pol = EnterprisePolicy {
            lock_remote_content_blocked: true,
            ..EnterprisePolicy::default()
        };
        let sum = fetch_remote_images_with_policy(
            &db,
            &conn,
            &sem,
            &["https://cdn.corp.invalid/a.png".to_owned()],
            &pol,
            100,
        );
        assert_eq!(sum.blocked_count, 1);
        assert_eq!(sum.fetched_count, 0);
        assert!(sum.failed_reasons.contains_key("https://cdn.corp.invalid/a.png"));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "remote-content")]
    #[test]
    fn duplicate_scrubbed_urls_keep_all_mappings_and_failed_reasons() {
        use std::io::{Cursor, Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut png = Vec::new();
        image::RgbaImage::from_pixel(4, 4, image::Rgba([10, 200, 10, 255]))
            .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok((mut sock, _)) = listener.accept() {
                    let _ = sock.set_nonblocking(false);
                    let mut req = [0u8; 1024];
                    let _ = sock.read(&mut req);
                    let req_s = String::from_utf8_lossy(&req);
                    if req_s.contains("/403.png") {
                        let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    } else {
                        let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", png.len());
                        let _ = sock.write_all(hdr.as_bytes());
                        let _ = sock.write_all(&png);
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("tmail-dup-proxy-{}", uuid::Uuid::new_v4()));
        let db = MailDatabase::open_encrypted(
            &dir.join("mail.db"),
            &mail_storage::crypto::SecretKey::random().unwrap(),
        )
        .unwrap();
        let sem = DecodeByteSemaphore::new(GLOBAL_DECODE_BYTE_BUDGET);
        let conn = crate::tls::StrictTlsConnector::new_without_session_resumption().unwrap();
        let u1 = format!("http://127.0.0.1:{port}/pic.png?utm_source=a");
        let u2 = format!("http://127.0.0.1:{port}/pic.png?utm_source=b");
        let u3 = format!("http://127.0.0.1:{port}/403.png");
        let sum = enabled::fetch_remote_images_for_test_loopback(
            &db,
            &conn,
            &sem,
            &[u1.clone(), u2.clone(), u3.clone()],
            100,
        );
        assert_eq!(sum.fetched_count, 2);
        assert_eq!(sum.blocked_count, 1);
        assert!(sum.resolved_data_uris.contains_key(&u1));
        assert!(sum.resolved_data_uris.contains_key(&u2));
        assert!(sum.failed_reasons.get(&u3).is_some_and(|r| r.contains("403")));

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "remote-content")]
    #[test]
    fn decodes_gzip_png_safe_svg_cdr_and_bmp_while_blocking_malicious_svg() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::{Cursor, Write};

        let sem = DecodeByteSemaphore::new(GLOBAL_DECODE_BYTE_BUDGET);

        // 1. Gzip-compressed PNG (CDN Content-Encoding: gzip) decodes cleanly.
        let mut png = Vec::new();
        image::RgbaImage::from_pixel(8, 8, image::Rgba([20, 120, 240, 255]))
            .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&png).unwrap();
        let gz_png = gz.finish().unwrap();
        let dec_gz = decode_image_with_meta(&gz_png, Some("image/png"), Some("gzip"), &sem)
            .expect("gzip PNG should decode");
        assert_eq!((dec_gz.width, dec_gz.height), (8, 8));
        assert!(dec_gz.png_data_uri.starts_with("data:image/png;base64,"));

        // 2. Clean static SVG with standard XML namespace rasterizes to static PNG.
        let clean_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32"><rect width="32" height="32" fill="blue"/><circle cx="16" cy="16" r="8" fill="white"/></svg>"#;
        let dec_svg = decode_image_with_meta(clean_svg, Some("image/svg+xml"), None, &sem)
            .expect("clean pure-vector SVG should CDR to PNG");
        assert_eq!((dec_svg.width, dec_svg.height), (32, 32));
        assert!(dec_svg.png_data_uri.starts_with("data:image/png;base64,"));

        // 3. Gzip-compressed safe SVG also works.
        let mut gz_svg_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_svg_enc.write_all(clean_svg).unwrap();
        let gz_svg = gz_svg_enc.finish().unwrap();
        let dec_gz_svg = decode_image_with_meta(&gz_svg, Some("image/svg+xml"), Some("gzip"), &sem)
            .expect("gzipped clean SVG should CDR to PNG");
        assert_eq!((dec_gz_svg.width, dec_gz_svg.height), (32, 32));

        // 4. Malicious SVGs are strictly blocked.
        for evil in [
            br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#.as_slice(),
            br#"<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>"#.as_slice(),
            br#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><html></html></foreignObject></svg>"#.as_slice(),
            br#"<svg xmlns="http://www.w3.org/2000/svg" onload="evil()"><rect width="10" height="10"/></svg>"#.as_slice(),
            br#"<svg xmlns="http://www.w3.org/2000/svg"><image href="https://evil.invalid/track.png"/></svg>"#.as_slice(),
        ] {
            assert!(
                decode_image_with_meta(evil, Some("image/svg+xml"), None, &sem).is_err(),
                "malicious SVG must be blocked: {}",
                String::from_utf8_lossy(evil)
            );
        }

        // 5. BMP decodes and CDR re-encodes to PNG.
        let mut bmp = Vec::new();
        image::RgbaImage::from_pixel(6, 4, image::Rgba([255, 0, 128, 255]))
            .write_to(&mut Cursor::new(&mut bmp), image::ImageFormat::Bmp)
            .unwrap();
        let dec_bmp = decode_image_with_meta(&bmp, Some("image/bmp"), None, &sem)
            .expect("BMP should decode");
        assert_eq!((dec_bmp.width, dec_bmp.height), (6, 4));

        // 6. Unknown non-bitmap payload reports ct/ce/magic diagnostics.
        let err = decode_image_with_meta(b"NOT_AN_IMAGE", Some("application/octet-stream"), None, &sem)
            .unwrap_err();
        assert!(err.contains("ct=application/octet-stream"), "got: {err}");
        assert!(err.contains("ce=none"), "got: {err}");
        assert!(err.contains("magic=4E4F545F"), "got: {err}");
    }
}
