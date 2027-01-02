//! Two-stage email rendering pipeline:
//! - Stage 1: MIME parsing (`mail-parser` + `full_encoding`), plain-text escape hatch,
//!   and attachment/Bidi inventory.
//! - Stage 2: Streaming pre-scan -> HTML/CSS sanitization -> Blitz layout -> 512 px CPU
//!   tile rasterization + link hit-target extraction.

use anyrender::ImageRenderer;
use anyrender_vello_cpu::VelloCpuImageRenderer;
use blitz_dom::{DocumentConfig, Point, StyleThreading, UserAgentStylesheet};
use blitz_html::HtmlDocument;
use blitz_traits::net::{Bytes, NetHandler, NetProvider, Request as NetRequest};
use blitz_traits::shell::{ColorScheme, Viewport};
use mail_core::ipc::{
    AttachmentMeta, ExtractedAttachmentItem, LinkHitTarget, NormalizedRect, Stage1Summary,
    Stage2Result, TextSpanBox, TileMeta,
};
use mail_core::{EscapeHatchReason, PixelFormat, RenderStage, SandboxStatus, ScanState};
use mail_parser::{Address, MessageParser, MimeHeaders};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use url::Url;

const MAX_INMEMORY_IMAGE_BYTES: usize = 16 * 1024 * 1024;

/// Strictly zero-egress in-memory `NetProvider` for Blitz.
/// Serves ONLY host-verified `data:image/*;base64,...` URIs and inline MIME `cid:` parts.
/// Every other scheme (`http`, `https`, `file`, etc.) is rejected immediately without touching the OS network.
struct InMemoryMailNetProvider {
    cid_images: Arc<HashMap<String, Vec<u8>>>,
}

impl NetProvider for InMemoryMailNetProvider {
    fn fetch(&self, _doc_id: usize, request: NetRequest, handler: Box<dyn NetHandler>) {
        let url_str = request.url.as_str();
        let lower = url_str.to_ascii_lowercase();
        if lower.starts_with("data:image/") {
            if let Some(bytes) = decode_data_uri_image(url_str) {
                let mut single_budget = crate::inline_image_cdr::InlineImageBudget::default();
                if let Ok(clean_png) =
                    crate::inline_image_cdr::sanitize_inline_image_cdr(&bytes, &mut single_budget)
                {
                    handler.bytes(url_str.to_owned(), Bytes::from(clean_png));
                    return;
                }
            }
            handler.error(
                url_str.to_owned(),
                "invalid, disallowed, or oversized in-memory data: image".to_owned(),
            );
            return;
        }
        if let Some(raw_cid) = url_str
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("cid:"))
            .map(|_| &url_str[4..])
        {
            let key = normalize_cid(raw_cid);
            if let Some(bytes) = self.cid_images.get(&key) {
                handler.bytes(url_str.to_owned(), Bytes::from(bytes.clone()));
                return;
            }
            handler.error(url_str.to_owned(), "inline cid image not found".to_owned());
            return;
        }
        handler.error(
            url_str.to_owned(),
            "zero-egress worker denied external fetch".to_owned(),
        );
    }
}

fn normalize_cid(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase()
}

fn decode_data_uri_image(uri: &str) -> Option<Vec<u8>> {
    let (meta, payload) = uri.split_once(',')?;
    if !meta.to_ascii_lowercase().ends_with(";base64") {
        return None;
    }
    decode_base64_bytes(payload)
}

pub(crate) fn decode_base64_bytes(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
            if out.len() > MAX_INMEMORY_IMAGE_BYTES {
                return None;
            }
        }
    }
    Some(out)
}

const MAX_DOCUMENT_HEIGHT_PX: u32 = 32_768;
const MAX_TILES_PER_DOCUMENT: u32 = 64;

const MAIL_UA_CSS: &str = r#"
html, body {
  background: rgb(255, 255, 255);
  color: rgb(26, 29, 35);
  margin: 0;
  padding: 16px;
  font-family: sans-serif;
  font-size: 14px;
  line-height: 1.5;
  overflow-wrap: break-word;
  word-break: normal;
}
table { max-width: 100%; }
img { max-width: 100%; height: auto; }
pre { white-space: pre-wrap; }
a { color: rgb(37, 99, 235); }
[data-tmail-display="table-cell"] { display: table-cell !important; }
[data-tmail-display="table-row"] { display: table-row !important; }
[data-tmail-display="table-row-group"] { display: table-row-group !important; }
[data-tmail-display="table-header-group"] { display: table-header-group !important; }
[data-tmail-display="table-footer-group"] { display: table-footer-group !important; }
"#;

static MAIL_UA_SHEET: LazyLock<UserAgentStylesheet> =
    LazyLock::new(|| UserAgentStylesheet::parse(MAIL_UA_CSS));

const MAIL_UA_DARK_CSS: &str = r#"
html, body {
  background: rgb(26, 29, 36);
  color: rgb(232, 236, 244);
  margin: 0;
  padding: 16px;
  font-family: sans-serif;
  font-size: 14px;
  line-height: 1.5;
  overflow-wrap: break-word;
  word-break: normal;
}
table { max-width: 100%; }
img { max-width: 100%; height: auto; }
pre { white-space: pre-wrap; }
a { color: rgb(120, 172, 255); }
[data-tmail-display="table-cell"] { display: table-cell !important; }
[data-tmail-display="table-row"] { display: table-row !important; }
[data-tmail-display="table-row-group"] { display: table-row-group !important; }
[data-tmail-display="table-header-group"] { display: table-header-group !important; }
[data-tmail-display="table-footer-group"] { display: table-footer-group !important; }
"#;

static MAIL_UA_DARK_SHEET: LazyLock<UserAgentStylesheet> =
    LazyLock::new(|| UserAgentStylesheet::parse(MAIL_UA_DARK_CSS));

/// Parsed Stage 1 message contents plus optional raw HTML body for Stage 2.
#[derive(Debug, Clone)]
pub struct Stage1Extracted {
    pub summary: Stage1Summary,
    pub html_body: Option<String>,
    pub inline_cid_images: HashMap<String, Vec<u8>>,
}

/// Complete Stage 2 output: metadata + flat contiguous tile pixel buffer.
#[derive(Debug, Clone)]
pub struct RenderedTiles {
    pub result: Stage2Result,
    pub pixel_buffer: Vec<u8>,
}

fn contains_bidi_override(name: &str) -> bool {
    name.chars().any(|ch| {
        matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
        )
    })
}

fn first_sender(addr: Option<&Address<'_>>) -> (String, String) {
    if let Some(addr) = addr {
        match addr {
            Address::List(list) => {
                if let Some(first) = list.first() {
                    let disp = first.name().unwrap_or_default().to_owned();
                    let email = first.address().unwrap_or_default().to_owned();
                    return (disp, email);
                }
            }
            Address::Group(groups) => {
                if let Some(first) = groups.first().and_then(|g| g.addresses.first()) {
                    let disp = first.name().unwrap_or_default().to_owned();
                    let email = first.address().unwrap_or_default().to_owned();
                    return (disp, email);
                }
            }
        }
    }
    (String::new(), String::new())
}

const MAX_EXTRACTED_ATTACHMENTS_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_SINGLE_EXTRACTED_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

fn part_mime_type(part: &mail_parser::MessagePart<'_>) -> String {
    part.content_type()
        .map(|ct| match &ct.c_subtype {
            Some(sub) => format!("{}/{}", ct.c_type, sub),
            None => ct.c_type.to_string(),
        })
        .unwrap_or_else(|| "application/octet-stream".to_owned())
}

/// Generates a readable fallback filename for unnamed MIME attachment parts
/// (such as bounce `message/delivery-status` and `message/rfc822`).
pub fn default_attachment_filename(mime_type: &str, idx: usize) -> String {
    let lower = mime_type.trim().to_ascii_lowercase();
    match lower.as_str() {
        "message/delivery-status" => "delivery-status.txt".to_owned(),
        "message/global-delivery-status" => "delivery-status.txt".to_owned(),
        "message/rfc822" | "message/global" => "original-message.eml".to_owned(),
        "message/disposition-notification" => "read-receipt.txt".to_owned(),
        "text/calendar" => "invite.ics".to_owned(),
        "text/vcard" | "text/x-vcard" => "contact.vcf".to_owned(),
        "text/plain" => format!("part-{}.txt", idx + 1),
        "text/html" => format!("part-{}.html", idx + 1),
        "text/csv" => format!("table-{}.csv", idx + 1),
        "application/pdf" => format!("document-{}.pdf", idx + 1),
        "application/pgp-signature" => "signature.asc".to_owned(),
        "application/pgp-keys" => "public-key.asc".to_owned(),
        "application/pkcs7-signature" | "application/x-pkcs7-signature" => "smime.p7s".to_owned(),
        "image/png" => format!("image-{}.png", idx + 1),
        "image/jpeg" | "image/jpg" => format!("image-{}.jpg", idx + 1),
        "image/gif" => format!("image-{}.gif", idx + 1),
        "image/webp" => format!("image-{}.webp", idx + 1),
        _ => format!("attachment-{}.bin", idx + 1),
    }
}

fn deduplicate_filename(base: String, used: &mut HashMap<String, usize>) -> String {
    let key = base.to_ascii_lowercase();
    let count = used.entry(key).or_insert(0);
    *count += 1;
    if *count == 1 {
        return base;
    }
    if let Some((stem, ext)) = base.rsplit_once('.') {
        format!("{stem}-{}.{ext}", *count)
    } else {
        format!("{base}-{}", *count)
    }
}

/// Extracts attachment raw bytes inside the sandboxed worker with bounded memory caps.
pub fn extract_attachments_payload(
    raw_eml: &[u8],
    target_part_ids: &[String],
) -> (Vec<ExtractedAttachmentItem>, Vec<u8>) {
    let Some(msg) = MessageParser::default().parse(raw_eml) else {
        return (Vec::new(), Vec::new());
    };
    let mut items = Vec::new();
    let mut payload = Vec::new();
    let mut used_names: HashMap<String, usize> = HashMap::new();
    for (idx, part) in msg.attachments().enumerate() {
        let part_id = format!("att-{idx}");
        let mime_type = part_mime_type(part);
        let raw_name = part
            .attachment_name()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let filename = match raw_name {
            Some(n) => n.to_owned(),
            None => deduplicate_filename(default_attachment_filename(&mime_type, idx), &mut used_names),
        };
        if !target_part_ids.is_empty() && !target_part_ids.iter().any(|id| id == &part_id) {
            continue;
        }
        let bytes = part.contents();
        if bytes.len() > MAX_SINGLE_EXTRACTED_ATTACHMENT_BYTES
            || payload.len().saturating_add(bytes.len()) > MAX_EXTRACTED_ATTACHMENTS_TOTAL_BYTES
        {
            items.push(ExtractedAttachmentItem {
                part_id,
                filename,
                mime_type,
                byte_offset: payload.len(),
                byte_len: 0,
                truncated_or_skipped: true,
            });
            continue;
        }
        let offset = payload.len();
        payload.extend_from_slice(bytes);
        items.push(ExtractedAttachmentItem {
            part_id,
            filename,
            mime_type,
            byte_offset: offset,
            byte_len: bytes.len(),
            truncated_or_skipped: false,
        });
    }
    (items, payload)
}

/// Stage 1: parses raw RFC5322/MIME bytes via `mail-parser` (`full_encoding`),
/// extracting plain text (with HTML fallback), sender metadata, and attachments.
pub fn extract_stage1(request_id: u64, raw_eml: &[u8]) -> Stage1Extracted {
    let parsed = MessageParser::default().parse(raw_eml);
    let Some(msg) = parsed else {
        return Stage1Extracted {
            summary: Stage1Summary {
                request_id,
                subject: String::new(),
                from_display: String::new(),
                from_address: String::new(),
                plain_text: String::from_utf8_lossy(raw_eml).into_owned(),
                has_html: false,
                attachments: Vec::new(),
                remote_resource_count: 0,
                remote_image_urls: Vec::new(),
            },
            html_body: None,
            inline_cid_images: HashMap::new(),
        };
    };

    let subject = msg.subject().unwrap_or_default().to_owned();
    let (from_display, from_address) = first_sender(msg.from());

    let html_body = msg.body_html(0).map(|s| s.into_owned());
    let has_html = html_body.is_some();

    let mut plain_text = String::new();
    if let Some(txt) = msg.body_text(0) {
        plain_text = txt.into_owned();
    } else if let Some(ref html) = html_body {
        plain_text = strip_html_fallback(html);
    }

    let mut attachments = Vec::new();
    let mut used_names: HashMap<String, usize> = HashMap::new();
    for (idx, part) in msg.attachments().enumerate() {
        let mime_type = part_mime_type(part);
        let raw_name = part
            .attachment_name()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let filename = match raw_name {
            Some(n) => n.to_owned(),
            None => deduplicate_filename(default_attachment_filename(&mime_type, idx), &mut used_names),
        };
        let size_bytes = part.contents().len() as u64;
        let has_bidi_override = contains_bidi_override(&filename);
        let scan_state = if has_bidi_override {
            ScanState::Suspicious
        } else {
            ScanState::Unscanned
        };
        attachments.push(AttachmentMeta {
            part_id: format!("att-{idx}"),
            filename,
            mime_type,
            size_bytes,
            has_bidi_override,
            scan_state,
            scan_engine: None,
            scan_detail: None,
        });
    }

    let pre_scan_info = html_body
        .as_deref()
        .and_then(|h| crate::pre_scan::pre_scan_html(h).ok());
    let remote_resource_count = pre_scan_info
        .as_ref()
        .map(|r| r.external_img_count)
        .unwrap_or(0);
    let remote_image_urls = pre_scan_info
        .map(|r| r.remote_image_urls)
        .unwrap_or_default();

    let mut inline_cid_images = HashMap::new();
    for part in &msg.parts {
        if inline_cid_images.len() >= crate::inline_image_cdr::MAX_INLINE_IMAGES_PER_EMAIL {
            break;
        }
        let Some(cid) = part.content_id() else {
            continue;
        };
        let is_non_svg_image = part.content_type().is_some_and(|ct| {
            ct.c_type.eq_ignore_ascii_case("image")
                && !ct
                    .c_subtype
                    .as_deref()
                    .is_some_and(|st| st.to_ascii_lowercase().contains("svg"))
        });
        if !is_non_svg_image {
            continue;
        }
        let raw_bytes = part.contents();
        // Enforce strict passive bitmap magic-byte whitelist immediately at Stage 1
        // (never trust claimed `Content-Type: image/png` on disguised executables/SVG/HTML).
        if !raw_bytes.is_empty()
            && raw_bytes.len() <= crate::inline_image_cdr::MAX_INLINE_IMAGE_BYTES
            && crate::inline_image_cdr::detect_passive_bitmap_magic(raw_bytes).is_some()
        {
            inline_cid_images.insert(normalize_cid(cid), raw_bytes.to_vec());
        }
    }

    Stage1Extracted {
        summary: Stage1Summary {
            request_id,
            subject,
            from_display,
            from_address,
            plain_text,
            has_html,
            attachments,
            remote_resource_count,
            remote_image_urls,
        },
        html_body,
        inline_cid_images,
    }
}

fn strip_html_fallback(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn html_url_end_index(candidate: &str) -> usize {
    let bytes = candidate.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &candidate[i..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch.is_whitespace()
            || ch.is_control()
            || matches!(
                ch,
                '<' | '>'
                    | '"'
                    | '\''
                    | '`'
                    | '，'
                    | '。'
                    | '；'
                    | '：'
                    | '（'
                    | '）'
                    | '【'
                    | '】'
                    | '《'
                    | '》'
                    | '「'
                    | '」'
                    | '『'
                    | '』'
                    | '、'
            )
        {
            break;
        }
        if ch == '&' {
            let lower_head: String = rest.chars().take(8).collect::<String>().to_ascii_lowercase();
            if lower_head.starts_with("&amp;") {
                i += 5;
                continue;
            }
            if lower_head.starts_with("&lt;")
                || lower_head.starts_with("&gt;")
                || lower_head.starts_with("&quot;")
                || lower_head.starts_with("&apos;")
                || lower_head.starts_with("&#39;")
                || lower_head.starts_with("&nbsp;")
            {
                break;
            }
        }
        i += ch.len_utf8();
    }
    let mut url = &candidate[..i];
    loop {
        if let Some(stripped) = url.strip_suffix("&amp;") {
            url = stripped;
            continue;
        }
        if let Some(last) = url.chars().last() {
            if matches!(last, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}') {
                url = &url[..url.len() - last.len_utf8()];
                continue;
            }
        }
        break;
    }
    url.len()
}

/// Auto-linkifies bare `https://`, `http://`, and `mailto:` URLs inside an already
/// HTML-escaped text node (never called inside `<a>` or `<style>`).
fn linkify_html_text_segment(text: &str, out: &mut String) {
    let mut rest = text;
    while !rest.is_empty() {
        let next_https = rest.find("https://");
        let next_http = rest.find("http://");
        let next_mailto = rest.find("mailto:");
        let next_pos = [next_https, next_http, next_mailto].into_iter().flatten().min();
        let Some(pos) = next_pos else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..pos]);
        let candidate = &rest[pos..];
        let url_len = html_url_end_index(candidate);
        let url = &candidate[..url_len];
        let is_valid = if let Some(addr) = url.strip_prefix("mailto:") {
            addr.contains('@') && addr.contains('.') && addr.len() >= 5
        } else {
            url.len() > "http://a.b".len()
        };
        if is_valid {
            out.push_str("<a href=\"");
            out.push_str(url);
            out.push_str("\">");
            out.push_str(url);
            out.push_str("</a>");
            rest = &candidate[url_len..];
        } else {
            let step = url_len.max(1);
            out.push_str(&candidate[..step]);
            rest = &candidate[step..];
        }
    }
}

fn is_void_html_tag(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_block_break_tag(name: &str) -> bool {
    matches!(
        name,
        "br" | "hr"
            | "div"
            | "p"
            | "li"
            | "ul"
            | "ol"
            | "dl"
            | "dt"
            | "dd"
            | "table"
            | "thead"
            | "tbody"
            | "tfoot"
            | "tr"
            | "td"
            | "th"
            | "caption"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "blockquote"
            | "pre"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "figure"
            | "figcaption"
            | "center"
            | "body"
            | "head"
            | "html"
            | "style"
    )
}

fn is_structural_no_span_parent(name: &str) -> bool {
    matches!(
        name,
        "html" | "head" | "table" | "thead" | "tbody" | "tfoot" | "tr" | "colgroup" | "ul" | "ol" | "dl"
    )
}

/// Post-sanitization HTML normalizer run strictly AFTER `ammonia`:
/// 1) Wraps bare `http://`/`https://`/`mailto:` URLs in text nodes (strictly outside `<a>` and
///    `<style>`) into real `<a href>` elements so Blitz renders them as links with pixel-accurate
///    `inline_fragment_rects` hover/click hitboxes.
/// 2) Wraps `<br>`-delimited and `<pre>` newline-delimited logical lines in lightweight inline
///    `<span class="tmail-seg">` segments so long single-`<div>` / `<pre>` emails (e.g. >2 KiB
///    Gmail/Apps-Script newsletters) get crisp per-line text selection hitboxes without altering layout.
fn enhance_sanitized_html_for_interaction(html: &str) -> String {
    let mut out = String::with_capacity(html.len() + html.len() / 8);
    let mut open_tags: Vec<String> = Vec::new();
    let mut seg_open_depth: Option<usize> = None;

    let close_seg = |out: &mut String, seg_open_depth: &mut Option<usize>| {
        if seg_open_depth.take().is_some() {
            out.push_str("</span>");
        }
    };

    let bytes = html.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            // Find matching '>' for this tag/comment.
            let end_rel = if html[pos..].starts_with("<!--") {
                html[pos + 4..]
                    .find("-->")
                    .map(|r| 4 + r + 2)
                    .unwrap_or(bytes.len() - pos - 1)
            } else {
                html[pos..]
                    .find('>')
                    .unwrap_or(bytes.len() - pos - 1)
            };
            let tag = &html[pos..=pos + end_rel];
            pos += end_rel + 1;

            if tag.starts_with("<!--") || tag.starts_with("<!") || tag.starts_with("<?") {
                out.push_str(tag);
                continue;
            }

            let inner = tag.trim_start_matches('<').trim_end_matches('>').trim();
            let is_closing = inner.starts_with('/');
            let is_self_closing = inner.ends_with('/');
            let name_src = inner.trim_start_matches('/').trim_end_matches('/').trim();
            let tag_name = name_src
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();

            if is_closing {
                if let Some(d) = seg_open_depth {
                    if d >= open_tags.len() {
                        close_seg(&mut out, &mut seg_open_depth);
                    }
                }
                if let Some(match_idx) = open_tags.iter().rposition(|t| t == &tag_name) {
                    if let Some(d) = seg_open_depth {
                        if d > match_idx {
                            close_seg(&mut out, &mut seg_open_depth);
                        }
                    }
                    open_tags.truncate(match_idx);
                }
                out.push_str(tag);
            } else {
                if is_block_break_tag(&tag_name) {
                    close_seg(&mut out, &mut seg_open_depth);
                }
                out.push_str(tag);
                if !is_self_closing && !is_void_html_tag(&tag_name) && !tag_name.is_empty() {
                    open_tags.push(tag_name);
                }
            }
            continue;
        }

        // Plain text segment until next '<'.
        let next_lt = html[pos..].find('<').map(|r| pos + r).unwrap_or(bytes.len());
        let text = &html[pos..next_lt];
        pos = next_lt;

        let in_non_body_meta = open_tags
            .iter()
            .any(|t| matches!(t.as_str(), "head" | "style" | "script" | "title"));
        if in_non_body_meta {
            out.push_str(text);
            continue;
        }
        let parent_disallows_span = open_tags
            .last()
            .is_some_and(|t| is_structural_no_span_parent(t));
        if parent_disallows_span {
            out.push_str(text);
            continue;
        }

        let in_anchor = open_tags.iter().any(|t| t == "a");
        let in_pre = open_tags.iter().any(|t| t == "pre");

        if in_anchor {
            out.push_str(text);
            continue;
        }

        if in_pre {
            for chunk in text.split_inclusive('\n') {
                let (line, had_nl) = match chunk.strip_suffix('\n') {
                    Some(l) => (l, true),
                    None => (chunk, false),
                };
                if !line.trim().is_empty() {
                    if seg_open_depth.is_none() {
                        out.push_str("<span class=\"tmail-seg\">");
                        seg_open_depth = Some(open_tags.len());
                    }
                    linkify_html_text_segment(line, &mut out);
                } else {
                    out.push_str(line);
                }
                if had_nl {
                    close_seg(&mut out, &mut seg_open_depth);
                    out.push('\n');
                }
            }
        } else if !text.trim().is_empty() {
            if seg_open_depth.is_none() {
                out.push_str("<span class=\"tmail-seg\">");
                seg_open_depth = Some(open_tags.len());
            }
            linkify_html_text_segment(text, &mut out);
        } else {
            out.push_str(text);
        }
    }

    close_seg(&mut out, &mut seg_open_depth);
    out
}

fn canonical_table_display_for_tag(tag: &str) -> Option<&'static str> {
    match tag {
        "td" | "th" => Some("table-cell"),
        "tr" => Some("table-row"),
        "tbody" => Some("table-row-group"),
        "thead" => Some("table-header-group"),
        "tfoot" => Some("table-footer-group"),
        _ => None,
    }
}

fn is_valid_blitz_table_descendant_display(display: &str) -> bool {
    matches!(
        display.trim(),
        "table-row-group"
            | "table-header-group"
            | "table-footer-group"
            | "table-row"
            | "table-cell"
            | "table-column-group"
            | "table-column"
            | "contents"
    )
}

/// Repairs CSS responsive email patterns (e.g. `leemunroe` `<td style="display: block">`,
/// `<tr style="display: flex">`, `<tbody style="display: block">`) that trigger
/// `blitz-dom`'s `collect_table_cells` bug (`table.rs:738-764`) where non-table-display
/// descendants inside a `display: table` are silently dropped from layout and paint.
///
/// Strictly preserves `display: none` so hidden preheaders and anti-tracking blocks stay hidden.
/// Because `ammonia` strips untrusted `data-*` attributes, only this trusted post-resolve pass
/// can stamp `data-tmail-display`, which matches UA `!important` rules to beat author `!important`.
fn heal_blitz_table_display_conflicts(doc: &mut HtmlDocument) -> bool {
    let Ok(table_ids) = doc.query_selector_all("table") else {
        return false;
    };
    let mut fixes: Vec<(blitz_dom::NodeId, &'static str)> = Vec::new();
    let mut seen_fix = std::collections::HashSet::new();
    for table_id in table_ids {
        let tbl_disp = doc.resolved_style_value(table_id, "display");
        if tbl_disp != "table" && tbl_disp != "inline-table" {
            continue;
        }
        let mut stack: Vec<blitz_dom::NodeId> = doc
            .get_node(table_id)
            .map(|n| n.children.iter().copied().rev().collect())
            .unwrap_or_default();
        let mut visited = 0usize;
        while let Some(cid) = stack.pop() {
            visited += 1;
            if visited > 2048 {
                break;
            }
            let Some(node) = doc.get_node(cid) else {
                continue;
            };
            let Some(el) = node.element_data() else {
                continue;
            };
            let tag = (&*el.name.local).to_ascii_lowercase();
            let disp = doc.resolved_style_value(cid, "display");
            if disp == "none" {
                continue;
            }
            if let Some(canonical) = canonical_table_display_for_tag(&tag) {
                if !is_valid_blitz_table_descendant_display(&disp) {
                    if seen_fix.insert(cid) {
                        fixes.push((cid, canonical));
                    }
                    // A healed cell forms a fresh layout context; nested tables are checked in outer loop.
                    if canonical != "table-cell" {
                        if let Some(n) = doc.get_node(cid) {
                            stack.extend(n.children.iter().copied().rev());
                        }
                    }
                } else if disp != "table-cell" {
                    if let Some(n) = doc.get_node(cid) {
                        stack.extend(n.children.iter().copied().rev());
                    }
                }
            } else if disp == "contents"
                || matches!(
                    disp.as_str(),
                    "table-row-group" | "table-header-group" | "table-footer-group" | "table-row"
                )
            {
                if let Some(n) = doc.get_node(cid) {
                    stack.extend(n.children.iter().copied().rev());
                }
            }
        }
    }
    if fixes.is_empty() {
        return false;
    }
    let attr_name = blitz_dom::QualName::new(
        None,
        blitz_dom::ns!(),
        blitz_dom::LocalName::from("data-tmail-display"),
    );
    let mut mutator = doc.mutate();
    for (node_id, canonical) in fixes {
        mutator.set_attribute(node_id, attr_name.clone(), canonical);
    }
    true
}

fn host_mismatch_or_homograph(href: &str, display_text: &str) -> (bool, bool) {
    let Ok(url) = Url::parse(href.trim()) else {
        return (false, false);
    };
    let Some(href_host) = url.host_str() else {
        return (false, false);
    };
    let is_punycode = href_host.split('.').any(|lbl| lbl.starts_with("xn--"));

    let trimmed = display_text.trim().trim_matches(|c| c == '<' || c == '>' || c == '"');
    let text_looks_like_url = trimmed.starts_with("http://") || trimmed.starts_with("https://");
    let mismatch = if text_looks_like_url {
        Url::parse(trimmed)
            .ok()
            .and_then(|u| u.host_str().map(|h| !h.eq_ignore_ascii_case(href_host)))
            .unwrap_or(false)
    } else {
        false
    };
    (mismatch, is_punycode)
}

fn rgba_to_bgra_in_place(buf: &mut [u8]) {
    for px in buf.chunks_exact_mut(4) {
        px.swap(0, 2);
    }
}

/// Stage 2: enforces sandbox fail-closed policy, streams HTML through pre-scan,
/// sanitizes HTML + CSS, lays out with Blitz + CJK fallbacks, and rasterizes
/// into 512 px CPU tiles in the negotiated pixel format.
pub fn render_stage2_tiles(
    request_id: u64,
    sandbox: SandboxStatus,
    raw_html: &str,
    viewport_width_px: u32,
    scale_factor_milli: u32,
    pixel_format: PixelFormat,
    allow_remote_content: bool,
) -> RenderedTiles {
    render_stage2_tiles_with_images(
        request_id,
        sandbox,
        raw_html,
        viewport_width_px,
        scale_factor_milli,
        pixel_format,
        allow_remote_content,
        &HashMap::new(),
    )
}

/// Stage 2 variant accepting host-proxy-decoded safe bitmap Data URIs (worker stays zero-network).
#[allow(clippy::too_many_arguments)]
pub fn render_stage2_tiles_with_images(
    request_id: u64,
    sandbox: SandboxStatus,
    raw_html: &str,
    viewport_width_px: u32,
    scale_factor_milli: u32,
    pixel_format: PixelFormat,
    allow_remote_content: bool,
    resolved_remote_images: &HashMap<String, String>,
) -> RenderedTiles {
    render_stage2_tiles_with_options(
        request_id,
        sandbox,
        raw_html,
        viewport_width_px,
        scale_factor_milli,
        pixel_format,
        allow_remote_content,
        resolved_remote_images,
        false,
    )
}

/// Stage 2 variant supporting host-proxy images and optional reversible dark-mode HTML adaptation.
#[allow(clippy::too_many_arguments)]
pub fn render_stage2_tiles_with_options(
    request_id: u64,
    sandbox: SandboxStatus,
    raw_html: &str,
    viewport_width_px: u32,
    scale_factor_milli: u32,
    pixel_format: PixelFormat,
    allow_remote_content: bool,
    resolved_remote_images: &HashMap<String, String>,
    dark_mode_adapt: bool,
) -> RenderedTiles {
    render_stage2_tiles_with_assets(
        request_id,
        sandbox,
        raw_html,
        viewport_width_px,
        scale_factor_milli,
        pixel_format,
        allow_remote_content,
        resolved_remote_images,
        dark_mode_adapt,
        &HashMap::new(),
    )
}

/// Stage 2 variant supporting host-proxy images, inline `cid:` images, and dark-mode adaptation.
#[allow(clippy::too_many_arguments)]
pub fn render_stage2_tiles_with_assets(
    request_id: u64,
    sandbox: SandboxStatus,
    raw_html: &str,
    viewport_width_px: u32,
    scale_factor_milli: u32,
    pixel_format: PixelFormat,
    allow_remote_content: bool,
    resolved_remote_images: &HashMap<String, String>,
    dark_mode_adapt: bool,
    inline_cid_images: &HashMap<String, Vec<u8>>,
) -> RenderedTiles {
    let fail_result = |reason: EscapeHatchReason| RenderedTiles {
        result: Stage2Result {
            request_id,
            stage: RenderStage::PlainTextEscapeHatch { reason },
            document_height_px: 0,
            pixel_format,
            tiles: Vec::new(),
            links: Vec::new(),
            text_boxes: Vec::new(),
        },
        pixel_buffer: Vec::new(),
    };

    if sandbox != SandboxStatus::Enforced {
        return fail_result(EscapeHatchReason::SandboxFailClosed);
    }

    let report = match crate::pre_scan::pre_scan_html(raw_html) {
        Ok(rep) => rep,
        Err(reason) => return fail_result(reason),
    };

    if let RenderStage::PlainTextEscapeHatch { reason } =
        crate::plan_render_stage(sandbox, report.html_bytes, report.max_depth)
    {
        return fail_result(reason);
    }

    let sanitized = crate::sanitize::sanitize_email_html_with_cid_assets(
        raw_html,
        allow_remote_content,
        resolved_remote_images,
        dark_mode_adapt,
    );
    // Run full Content Disarm & Reconstruction (magic-byte whitelist + pixel quotas +
    // clean PNG re-encode) on every untrusted inline MIME `cid:` image inside the sandboxed
    // worker before Blitz decodes or paints anything.
    let mut merged_cids = HashMap::new();
    let mut inline_budget = crate::inline_image_cdr::InlineImageBudget::default();
    for (cid_key, raw_bytes) in inline_cid_images {
        if let Ok(clean_png) =
            crate::inline_image_cdr::sanitize_inline_image_cdr(raw_bytes, &mut inline_budget)
        {
            merged_cids.insert(normalize_cid(cid_key), clean_png);
        }
    }
    // Host-resolved remote images already underwent CDR in `privacy_proxy`.
    merged_cids.extend(sanitized.resolved_cid_images);
    let scale = (scale_factor_milli.max(500) as f64) / 1000.0;
    let width_px = viewport_width_px.clamp(240, 4096);
    let tile_h_max = crate::PreScanLimits::TILE_HEIGHT_PX;

    let enhanced_html = enhance_sanitized_html_for_interaction(&sanitized.html);
    let mut doc = HtmlDocument::from_html(
        &enhanced_html,
        DocumentConfig {
            viewport: Some(Viewport::new(
                width_px,
                tile_h_max,
                scale as f32,
                if dark_mode_adapt {
                    ColorScheme::Dark
                } else {
                    ColorScheme::Light
                },
            )),
            ua_stylesheets: vec![
                UserAgentStylesheet::default_sheet(),
                if dark_mode_adapt {
                    MAIL_UA_DARK_SHEET.clone()
                } else {
                    MAIL_UA_SHEET.clone()
                },
            ],
            font_ctx: Some(crate::cjk_fonts::build_mail_font_context()),
            style_threading: StyleThreading::Sequential,
            net_provider: Some(Arc::new(InMemoryMailNetProvider {
                cid_images: Arc::new(merged_cids),
            })),
            ..Default::default()
        },
    );

    doc.resolve_at_time_origin();
    // Heal responsive `<td/tr/tbody style="display:block|flex|...">` overrides inside
    // `display: table` before Blitz silently drops those subtrees in `collect_table_cells`.
    if heal_blitz_table_display_conflicts(&mut doc) {
        let prev_inc = doc.incremental_layout();
        doc.set_incremental_layout(false);
        doc.resolve_at_frame_time();
        doc.set_incremental_layout(prev_inc);
    }
    // Run follow-up passes so synchronous in-memory `cid:` image responses triggered during
    // `flush_pending_style_images()` and `<img>` construction are drained, applied, and laid out.
    for _ in 0..4 {
        doc.resolve_at_frame_time();
    }
    doc.set_viewport_scroll(Point { x: 0.0, y: 0.0 });

    let css_height = doc
        .try_root_element()
        .map(|el| el.final_layout().size.height.max(el.scroll_height()))
        .unwrap_or(0.0);
    let doc_height_px = ((css_height as f64 * scale).ceil() as u32)
        .clamp(1, MAX_DOCUMENT_HEIGHT_PX);

    let mut links = Vec::new();
    if let Ok(anchor_ids) = doc.query_selector_all("a[href]") {
        let doc_w_css = (width_px as f32) / (scale as f32);
        let doc_h_css = css_height.max(1.0);
        for node_id in anchor_ids {
            let Some(node) = doc.get_node(node_id) else {
                continue;
            };
            let Some(href) = node.attr(blitz_dom::local_name!("href")).map(str::to_owned) else {
                continue;
            };
            let display_text = node.text_content();
            let Some(rect) = doc.get_client_bounding_rect(node_id) else {
                continue;
            };
            let (text_host_mismatch, is_homograph_punycode) =
                host_mismatch_or_homograph(&href, &display_text);
            links.push(LinkHitTarget {
                bounds: NormalizedRect {
                    x: ((rect.x as f32) / doc_w_css).clamp(0.0, 1.0),
                    y: ((rect.y as f32) / doc_h_css).clamp(0.0, 1.0),
                    width: ((rect.width as f32) / doc_w_css).clamp(0.0, 1.0),
                    height: ((rect.height as f32) / doc_h_css).clamp(0.0, 1.0),
                },
                href,
                display_text,
                text_host_mismatch,
                is_homograph_punycode,
            });
        }
    }

    let mut text_boxes = Vec::new();
    let doc_w_css = (width_px as f32) / (scale as f32);
    let doc_h_css = css_height.max(1.0);
    if let Ok(text_ids) = doc.query_selector_all(
        "span.tmail-seg, p, li, td, th, h1, h2, h3, h4, h5, h6, blockquote, pre, a, div",
    ) {
        for node_id in text_ids.into_iter().take(4000) {
            let Some(node) = doc.get_node(node_id) else {
                continue;
            };
            let is_tmail_seg = node.element_data().is_some_and(|el| {
                &*el.name.local == "span"
                    && node
                        .attr(blitz_dom::local_name!("class"))
                        .is_some_and(|c| c.split_whitespace().any(|tok| tok == "tmail-seg"))
            });
            // Skip container elements that already have `span.tmail-seg` or nested block
            // children so only crisp per-line/leaf text boxes become selectable overlays.
            if !is_tmail_seg {
                let has_seg_or_block_child = node.children.iter().any(|&cid| {
                    doc.get_node(cid).is_some_and(|child| {
                        child.element_data().is_some_and(|el| {
                            let tag = &*el.name.local;
                            let child_is_seg = tag == "span"
                                && child
                                    .attr(blitz_dom::local_name!("class"))
                                    .is_some_and(|c| {
                                        c.split_whitespace().any(|tok| tok == "tmail-seg")
                                    });
                            child_is_seg
                                || matches!(
                                    tag,
                                    "div"
                                        | "p"
                                        | "table"
                                        | "tbody"
                                        | "thead"
                                        | "tr"
                                        | "ul"
                                        | "ol"
                                        | "li"
                                        | "blockquote"
                                        | "pre"
                                        | "section"
                                        | "article"
                                        | "header"
                                        | "footer"
                                        | "h1"
                                        | "h2"
                                        | "h3"
                                        | "h4"
                                        | "h5"
                                        | "h6"
                                )
                        })
                    })
                });
                if has_seg_or_block_child {
                    continue;
                }
            }
            let text = node
                .text_content()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if text.is_empty() || text.len() > 16_384 {
                continue;
            }
            let Some(rect) = doc.get_client_bounding_rect(node_id) else {
                continue;
            };
            if rect.width <= 0.0 || rect.height <= 0.0 {
                continue;
            }
            let bounds = NormalizedRect {
                x: ((rect.x as f32) / doc_w_css).clamp(0.0, 1.0),
                y: ((rect.y as f32) / doc_h_css).clamp(0.0, 1.0),
                width: ((rect.width as f32) / doc_w_css).clamp(0.0, 1.0),
                height: ((rect.height as f32) / doc_h_css).clamp(0.0, 1.0),
            };
            text_boxes.push(TextSpanBox { bounds, text });
        }
    }

    let mut tiles = Vec::new();
    let mut pixel_buffer = Vec::new();
    let mut y_px = 0u32;
    let mut tile_idx = 0u32;

    while y_px < doc_height_px && tile_idx < MAX_TILES_PER_DOCUMENT {
        let h_px = (doc_height_px - y_px).min(tile_h_max);
        doc.set_viewport_scroll(Point {
            x: 0.0,
            y: (y_px as f64) / scale,
        });

        let mut renderer = VelloCpuImageRenderer::new(width_px, h_px);
        let mut tile_rgba = vec![0u8; (width_px as usize) * (h_px as usize) * 4];
        renderer.render(
            |painter| {
                let mut safe_scene = crate::cpu_scene::CpuScene::new(painter);
                blitz_paint::paint_scene(&mut safe_scene, &mut doc, scale, width_px, h_px, 0, 0);
            },
            &mut tile_rgba,
        );

        let byte_offset = pixel_buffer.len();
        match pixel_format {
            PixelFormat::Rgba8 => pixel_buffer.extend_from_slice(&tile_rgba),
            PixelFormat::Bgra8 => {
                rgba_to_bgra_in_place(&mut tile_rgba);
                pixel_buffer.extend_from_slice(&tile_rgba);
            }
            PixelFormat::Rgb8 => {
                for px in tile_rgba.chunks_exact(4) {
                    pixel_buffer.extend_from_slice(&px[..3]);
                }
            }
        }
        let byte_len = pixel_buffer.len() - byte_offset;

        tiles.push(TileMeta {
            index: tile_idx,
            y_px,
            width_px,
            height_px: h_px,
            byte_offset,
            byte_len,
        });

        y_px += h_px;
        tile_idx += 1;
    }

    RenderedTiles {
        result: Stage2Result {
            request_id,
            stage: RenderStage::SanitizedHtmlTiles,
            document_height_px: doc_height_px,
            pixel_format,
            tiles,
            links,
            text_boxes,
        },
        pixel_buffer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_attachment_filenames_and_extraction_handle_bounce_parts() {
        let bounce_eml = concat!(
            "From: MAILER-DAEMON@mail.example.invalid\r\n",
            "To: alice@example.invalid\r\n",
            "Subject: Undelivered Mail\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/report; report-type=delivery-status; boundary=\"B1\"\r\n",
            "\r\n",
            "--B1\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n\r\n",
            "Your message could not be delivered.\r\n",
            "--B1\r\n",
            "Content-Type: message/delivery-status\r\n\r\n",
            "Reporting-MTA: dns; mail.example.invalid\r\n",
            "--B1\r\n",
            "Content-Type: message/rfc822\r\n\r\n",
            "From: alice@example.invalid\r\nSubject: Hi\r\n\r\nBody\r\n",
            "--B1--\r\n",
        );
        let stage1 = extract_stage1(7, bounce_eml.as_bytes());
        let names: Vec<_> = stage1
            .summary
            .attachments
            .iter()
            .map(|a| a.filename.as_str())
            .collect();
        assert_eq!(names, vec!["delivery-status.txt", "original-message.eml"]);

        let (items, payload) = extract_attachments_payload(bounce_eml.as_bytes(), &[]);
        assert_eq!(items.len(), 2);
        assert!(!items[0].truncated_or_skipped);
        assert!(items[0].byte_len > 0);
        assert!(items[1].byte_len > 0);
        assert_eq!(
            &payload[items[0].byte_offset..items[0].byte_offset + items[0].byte_len],
            b"Reporting-MTA: dns; mail.example.invalid"
        );
        assert_eq!(default_attachment_filename("application/pdf", 0), "document-1.pdf");
    }

    #[test]
    fn gmail_style_div_leaf_blocks_and_bare_urls_produce_text_boxes_and_links() {
        let html = concat!(
            "<div><div>示例简报标题</div>",
            "<div>- 来源: https://example.org/docs/guide</div></div>"
        );
        let rendered = render_stage2_tiles(
            9,
            SandboxStatus::Enforced,
            html,
            720,
            1000,
            PixelFormat::Bgra8,
            false,
        );
        assert!(
            rendered
                .result
                .text_boxes
                .iter()
                .any(|tb| tb.text.contains("示例简报标题"))
        );
        assert!(
            rendered
                .result
                .links
                .iter()
                .any(|l| l.href == "https://example.org/docs/guide"
                    && l.bounds.width > 0.0
                    && l.bounds.height > 0.0)
        );
    }

    #[test]
    fn long_single_div_br_digest_exceeding_2kb_produces_per_line_text_boxes_and_query_links() {
        // Reproduces >5 KiB single-container newsletter inside ONE `<div dir="ltr">` with `<br>`
        // and bare URLs containing `&amp;` query parameters.
        let mut body = String::from("<div dir=\"ltr\">示例简报标题（2026-01-01）<br><br>");
        for idx in 1..=12 {
            body.push_str(&format!(
                "{idx}. 示例条目 {idx}：这是一段包含中文与数字的较长测试摘要，用于确保单个 div 远超 2048 字节上限。<br>\
                 - 来源：https://redirect.example/url?q=https://example.org/news/{idx}&amp;source=mail&amp;ust=1700000000000000&amp;sa=E<br><br>"
            ));
        }
        body.push_str("</div>");
        assert!(body.len() > 3000);

        let rendered = render_stage2_tiles(
            10,
            SandboxStatus::Enforced,
            &body,
            780,
            1000,
            PixelFormat::Bgra8,
            false,
        );
        assert!(
            rendered.result.text_boxes.len() >= 20,
            "expected per-line text_boxes, got {}",
            rendered.result.text_boxes.len()
        );
        assert!(
            rendered
                .result
                .text_boxes
                .iter()
                .any(|tb| tb.text.contains("示例简报标题")),
            "missing header line in text_boxes"
        );
        assert_eq!(
            rendered.result.links.len(),
            12,
            "expected all 12 bare URLs linkified with decoded &amp; query params"
        );
        for (idx, link) in rendered.result.links.iter().enumerate() {
            assert_eq!(
                link.href,
                format!(
                    "https://redirect.example/url?q=https://example.org/news/{}&source=mail&ust=1700000000000000&sa=E",
                    idx + 1
                )
            );
            assert!(
                link.bounds.width > 0.0 && link.bounds.height > 0.0,
                "link {} must have non-zero Blitz inline rect: {:?}",
                idx + 1,
                link.bounds
            );
        }
    }

    #[test]
    fn long_pre_block_splits_lines_and_preserves_anchor_anti_phishing() {
        let html = concat!(
            "<pre>",
            "第一行摘要说明\n",
            "- 来源：https://example.org/a?x=1&amp;y=2\n",
            "第三行结束\n",
            "</pre>",
            "<p>Check <a href=\"https://evil.example/login\">https://bank.example/login</a></p>"
        );
        let rendered = render_stage2_tiles(
            11,
            SandboxStatus::Enforced,
            html,
            720,
            1000,
            PixelFormat::Bgra8,
            false,
        );
        assert!(rendered.result.text_boxes.iter().any(|tb| tb.text.contains("第一行摘要说明")));
        assert!(rendered.result.text_boxes.iter().any(|tb| tb.text.contains("第三行结束")));
        assert!(rendered.result.links.iter().any(|l| l.href == "https://example.org/a?x=1&y=2"));
        // Spoofed anchor must remain a single link with text_host_mismatch = true (no decoy link).
        let evil_links: Vec<_> = rendered
            .result
            .links
            .iter()
            .filter(|l| l.href.contains("evil.example") || l.href.contains("bank.example"))
            .collect();
        assert_eq!(evil_links.len(), 1);
        assert_eq!(evil_links[0].href, "https://evil.example/login");
        assert!(evil_links[0].text_host_mismatch);
    }

    #[test]
    fn stage1_drops_disguised_svg_and_pe_claiming_image_png_cid() {
        let eml = concat!(
            "From: attacker@example.invalid\r\n",
            "To: victim@example.invalid\r\n",
            "Subject: Disguised inline CID test\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/related; boundary=\"REL\"\r\n\r\n",
            "--REL\r\n",
            "Content-Type: text/html; charset=utf-8\r\n\r\n",
            "<img src=\"cid:fake_exe\"><img src=\"cid:fake_svg\"><img src=\"cid:real_png\">\r\n",
            "--REL\r\n",
            "Content-Type: image/png\r\n",
            "Content-ID: <fake_exe>\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "TVqQAAMAAAAEAAAA\r\n", // MZ... PE header claiming image/png
            "--REL\r\n",
            "Content-Type: image/svg+xml\r\n",
            "Content-ID: <fake_svg>\r\n\r\n",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>\r\n",
            "--REL\r\n",
            "Content-Type: image/png\r\n",
            "Content-ID: <real_png>\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==\r\n",
            "--REL--\r\n",
        );
        let stage1 = extract_stage1(12, eml.as_bytes());
        assert!(!stage1.inline_cid_images.contains_key("fake_exe"));
        assert!(!stage1.inline_cid_images.contains_key("fake_svg"));
        assert!(stage1.inline_cid_images.contains_key("real_png"));

        // Even if a caller injects raw disguised bytes directly into Stage 2, CDR rejects them
        // and still renders the valid real_png cleanly.
        let mut raw_cids = stage1.inline_cid_images.clone();
        raw_cids.insert("injected_pe".to_owned(), b"MZ\x90\x00disguised".to_vec());
        let rendered = render_stage2_tiles_with_assets(
            12,
            SandboxStatus::Enforced,
            stage1.html_body.as_deref().unwrap(),
            600,
            1000,
            PixelFormat::Bgra8,
            false,
            &HashMap::new(),
            false,
            &raw_cids,
        );
        assert_eq!(rendered.result.stage, RenderStage::SanitizedHtmlTiles);
        assert!(!rendered.pixel_buffer.is_empty());
    }
}
