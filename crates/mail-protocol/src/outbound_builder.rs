//! Anonymous RFC 5322 outbound message builder and pure-Rust JPEG/PNG/WebP
//! EXIF/metadata stripper (defaults to privacy-on, zero local hostname/IP leakage).

use crate::AnonymousOutboundPolicy;
use base64::Engine as _;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Jpeg,
    Png,
    Webp,
}

#[derive(Debug, Clone)]
pub struct OutboundAttachmentInput {
    pub filename: String,
    pub mime_type: String,
    pub data: Vec<u8>,
    /// Per-attachment override; `false` (default) strips EXIF/XMP/metadata when policy enables it.
    pub keep_image_metadata: bool,
}

#[derive(Debug, Clone)]
pub struct OutboundBuildRequest<'a> {
    pub from_email: &'a str,
    pub to_emails: &'a [String],
    pub cc_emails: &'a [String],
    /// Blind carbon copy addresses: included in SMTP RCPT TO envelope ONLY, NEVER written into MIME headers.
    pub bcc_emails: &'a [String],
    pub subject: &'a str,
    pub body_plain: &'a str,
    pub body_html: Option<&'a str>,
    pub in_reply_to: Option<&'a str>,
    pub references: Option<&'a str>,
    pub now_epoch_secs: i64,
    pub policy: AnonymousOutboundPolicy,
    pub attachments: &'a [OutboundAttachmentInput],
}

#[derive(Debug, Clone)]
pub struct BuiltOutboundEml {
    pub message_id: String,
    pub raw_eml: Vec<u8>,
    pub stripped_attachments: usize,
}

/// Builds an RFC 5322 outbound message respecting `AnonymousOutboundPolicy`.
pub fn build_anonymous_outbound_eml(req: &OutboundBuildRequest<'_>) -> Result<BuiltOutboundEml, String> {
    reject_crlf("from", req.from_email)?;
    reject_crlf("subject", req.subject)?;
    if req.to_emails.is_empty() && req.cc_emails.is_empty() && req.bcc_emails.is_empty() {
        return Err("outbound message requires at least one recipient".to_owned());
    }
    for to in req.to_emails {
        reject_crlf("to", to)?;
    }
    for cc in req.cc_emails {
        reject_crlf("cc", cc)?;
    }
    for bcc in req.bcc_emails {
        reject_crlf("bcc", bcc)?;
    }
    if let Some(irt) = req.in_reply_to {
        reject_crlf("in_reply_to", irt)?;
    }
    if let Some(refs) = req.references {
        reject_crlf("references", refs)?;
    }

    let domain = req
        .from_email
        .split_once('@')
        .map(|(_, d)| d.trim())
        .filter(|d| !d.is_empty())
        .unwrap_or("localhost.invalid");
    let message_id = format!("<{}@{domain}>", Uuid::new_v4().hyphenated());
    let _utc_only = req.policy.utc_date;
    let date_header = format_rfc2822_utc(req.now_epoch_secs);

    let mut eml = String::new();
    eml.push_str(&format!("From: <{}>\r\n", req.from_email.trim()));
    if !req.to_emails.is_empty() {
        let to_joined: Vec<String> = req
            .to_emails
            .iter()
            .map(|addr| format!("<{}>", addr.trim()))
            .collect();
        eml.push_str(&format!("To: {}\r\n", to_joined.join(", ")));
    }
    if !req.cc_emails.is_empty() {
        let cc_joined: Vec<String> = req
            .cc_emails
            .iter()
            .map(|addr| format!("<{}>", addr.trim()))
            .collect();
        eml.push_str(&format!("Cc: {}\r\n", cc_joined.join(", ")));
    }
    eml.push_str(&format!("Subject: {}\r\n", encode_header_utf8_if_needed(req.subject)));
    eml.push_str(&format!("Date: {date_header}\r\n"));
    eml.push_str(&format!("Message-ID: {message_id}\r\n"));
    if let Some(irt) = req.in_reply_to.map(str::trim).filter(|s| !s.is_empty()) {
        eml.push_str(&format!("In-Reply-To: {irt}\r\n"));
    }
    if let Some(refs) = req.references.map(str::trim).filter(|s| !s.is_empty()) {
        eml.push_str(&format!("References: {refs}\r\n"));
    }
    eml.push_str("MIME-Version: 1.0\r\n");
    // Omit X-Mailer / User-Agent unless explicitly disabled by policy.
    if !req.policy.strip_x_mailer {
        eml.push_str("X-Mailer: Tmail\r\n");
    }

    let mut stripped_attachments = 0usize;
    if req.attachments.is_empty() && req.body_html.is_none() {
        eml.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        eml.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        let b64 = wrap_base64(&base64::engine::general_purpose::STANDARD.encode(req.body_plain.as_bytes()));
        eml.push_str(&b64);
    } else {
        let mixed_boundary = format!("=_TmailMix_{}", Uuid::new_v4().simple());
        eml.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{mixed_boundary}\"\r\n\r\n"
        ));

        // Body section
        eml.push_str(&format!("--{mixed_boundary}\r\n"));
        if let Some(html) = req.body_html {
            let alt_boundary = format!("=_TmailAlt_{}", Uuid::new_v4().simple());
            eml.push_str(&format!(
                "Content-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\r\n"
            ));
            eml.push_str(&format!("--{alt_boundary}\r\n"));
            eml.push_str("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
            eml.push_str(&wrap_base64(
                &base64::engine::general_purpose::STANDARD.encode(req.body_plain.as_bytes()),
            ));
            eml.push_str(&format!("--{alt_boundary}\r\n"));
            eml.push_str("Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
            eml.push_str(&wrap_base64(
                &base64::engine::general_purpose::STANDARD.encode(html.as_bytes()),
            ));
            eml.push_str(&format!("--{alt_boundary}--\r\n"));
        } else {
            eml.push_str("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
            eml.push_str(&wrap_base64(
                &base64::engine::general_purpose::STANDARD.encode(req.body_plain.as_bytes()),
            ));
        }

        for att in req.attachments {
            reject_crlf("attachment filename", &att.filename)?;
            reject_crlf("attachment mime_type", &att.mime_type)?;
            let payload_bytes = if req.policy.strip_image_exif && !att.keep_image_metadata {
                if let Some((cleaned, _fmt)) = strip_image_metadata_if_image(&att.data)? {
                    stripped_attachments += 1;
                    cleaned
                } else {
                    att.data.clone()
                }
            } else {
                att.data.clone()
            };

            let safe_name = att.filename.replace(['"', '\\'], "_");
            eml.push_str(&format!("--{mixed_boundary}\r\n"));
            eml.push_str(&format!(
                "Content-Type: {}; name=\"{}\"\r\n",
                att.mime_type,
                encode_header_utf8_if_needed(&safe_name)
            ));
            eml.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{}\"\r\n",
                encode_header_utf8_if_needed(&safe_name)
            ));
            eml.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            eml.push_str(&wrap_base64(
                &base64::engine::general_purpose::STANDARD.encode(&payload_bytes),
            ));
        }
        eml.push_str(&format!("--{mixed_boundary}--\r\n"));
    }

    Ok(BuiltOutboundEml {
        message_id,
        raw_eml: eml.into_bytes(),
        stripped_attachments,
    })
}

/// Strips EXIF/XMP/text comment segments from JPEG, PNG, and WebP images without re-encoding pixels.
pub fn strip_image_metadata_if_image(bytes: &[u8]) -> Result<Option<(Vec<u8>, ImageFormat)>, String> {
    if bytes.starts_with(&[0xFF, 0xD8]) {
        return strip_jpeg_metadata(bytes).map(|v| Some((v, ImageFormat::Jpeg)));
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return strip_png_metadata(bytes).map(|v| Some((v, ImageFormat::Png)));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return strip_webp_metadata(bytes).map(|v| Some((v, ImageFormat::Webp)));
    }
    Ok(None)
}

fn strip_jpeg_metadata(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0x00 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.push(0xFF);
            out.push(marker);
            continue;
        }
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            break;
        }
        if marker == 0xDA {
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        if i + 2 > bytes.len() {
            return Err("truncated JPEG segment length".to_owned());
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            return Err("invalid JPEG segment length".to_owned());
        }
        let payload = &bytes[i + 2..i + seg_len];
        let drop_seg = marker == 0xFE
            || (marker == 0xE1
                && (payload.starts_with(b"Exif\0\0")
                    || payload.starts_with(b"http://ns.adobe.com/xap/")));
        if !drop_seg {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&bytes[i..i + seg_len]);
        }
        i += seg_len;
    }
    Ok(out)
}

fn strip_png_metadata(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..8]);
    let mut i = 8usize;
    while i < bytes.len() {
        if i + 12 > bytes.len() {
            return Err("truncated PNG chunk header".to_owned());
        }
        let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        let chunk_type = &bytes[i + 4..i + 8];
        let total_chunk = 12usize
            .checked_add(len)
            .ok_or_else(|| "PNG chunk length overflow".to_owned())?;
        if i + total_chunk > bytes.len() {
            return Err("truncated PNG chunk body".to_owned());
        }
        if !matches!(chunk_type, b"eXIf" | b"tEXt" | b"iTXt" | b"zTXt") {
            out.extend_from_slice(&bytes[i..i + total_chunk]);
        }
        i += total_chunk;
        if chunk_type == b"IEND" {
            break;
        }
    }
    Ok(out)
}

fn strip_webp_metadata(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..12]);
    let mut i = 12usize;
    while i < bytes.len() {
        if i + 8 > bytes.len() {
            return Err("truncated WebP RIFF chunk".to_owned());
        }
        let fourcc = &bytes[i..i + 4];
        let len = u32::from_le_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]) as usize;
        let padded = len + (len & 1);
        if i + 8 + padded > bytes.len() {
            return Err("truncated WebP chunk body".to_owned());
        }
        if fourcc != b"EXIF" && fourcc != b"XMP " {
            let chunk_start = out.len();
            out.extend_from_slice(&bytes[i..i + 8 + padded]);
            if fourcc == b"VP8X" && len >= 10 {
                // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) metadata flags in VP8X.
                out[chunk_start + 8] &= !(0x08 | 0x04);
            }
        }
        i += 8 + padded;
    }
    let riff_size = (out.len().saturating_sub(8)) as u32;
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());
    Ok(out)
}

fn reject_crlf(field: &str, value: &str) -> Result<(), String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(format!("forbidden control char in `{field}` header"));
    }
    Ok(())
}

fn encode_header_utf8_if_needed(s: &str) -> String {
    if s.is_ascii() {
        return s.to_owned();
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    format!("=?UTF-8?B?{b64}?=")
}

fn wrap_base64(b64: &str) -> String {
    let mut out = String::with_capacity(b64.len() + b64.len() / 38 + 4);
    for chunk in b64.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    if out.is_empty() {
        out.push_str("\r\n");
    }
    out
}

/// Formats UTC epoch seconds into RFC 2822 UTC string (`+0000`) with zero timezone leakage.
pub fn format_rfc2822_utc(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    // 1970-01-01 was Thursday (index 4 when Sun=0)
    let dow = match (days + 4).rem_euclid(7) {
        0 => "Sun",
        1 => "Mon",
        2 => "Tue",
        3 => "Wed",
        4 => "Thu",
        5 => "Fri",
        _ => "Sat",
    };

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let mon = match m {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    };

    format!("{dow}, {d:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} +0000")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_builder_anonymizes_headers_and_strips_jpeg_png_webp_exif() {
        // Synthetic JPEG with APP1 Exif GPS payload
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10];
        jpeg.extend_from_slice(b"Exif\0\0GPS_DATA");
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x11, 0x22, 0xFF, 0xD9]);

        // Synthetic PNG with tEXt metadata chunk
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&[0u8; 17]);
        png.extend_from_slice(&10u32.to_be_bytes());
        png.extend_from_slice(b"tEXt");
        png.extend_from_slice(b"Camera=GPS\0\0\0\0");
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0u8; 4]);

        // Synthetic WebP with EXIF chunk
        let mut webp = b"RIFF\x00\x00\x00\x00WEBP".to_vec();
        webp.extend_from_slice(b"EXIF");
        webp.extend_from_slice(&8u32.to_le_bytes());
        webp.extend_from_slice(b"GPS_EXIF");
        webp.extend_from_slice(b"VP8 ");
        webp.extend_from_slice(&4u32.to_le_bytes());
        webp.extend_from_slice(&[1, 2, 3, 4]);
        let rsz = (webp.len() - 8) as u32;
        webp[4..8].copy_from_slice(&rsz.to_le_bytes());

        let (c_jpg, _) = strip_image_metadata_if_image(&jpeg).unwrap().unwrap();
        assert!(!c_jpg.windows(8).any(|w| w == b"GPS_DATA"));
        let (c_png, _) = strip_image_metadata_if_image(&png).unwrap().unwrap();
        assert!(!c_png.windows(10).any(|w| w == b"Camera=GPS"));
        let (c_webp, _) = strip_image_metadata_if_image(&webp).unwrap().unwrap();
        assert!(!c_webp.windows(8).any(|w| w == b"GPS_EXIF"));

        let built = build_anonymous_outbound_eml(&OutboundBuildRequest {
            from_email: "alice@example.invalid",
            to_emails: &["bob@partner.invalid".to_owned()],
            cc_emails: &["carol@partner.invalid".to_owned()],
            bcc_emails: &["secret-bcc@shadow.invalid".to_owned()],
            subject: "Privacy Outbound",
            body_plain: "Hello from Tmail",
            body_html: None,
            in_reply_to: Some("<parent-1@partner.invalid>"),
            references: Some("<root-0@partner.invalid> <parent-1@partner.invalid>"),
            now_epoch_secs: 1_765_872_000,
            policy: AnonymousOutboundPolicy::default(),
            attachments: &[OutboundAttachmentInput {
                filename: "photo.jpg".to_owned(),
                mime_type: "image/jpeg".to_owned(),
                data: jpeg,
                keep_image_metadata: false,
            }],
        })
        .expect("build outbound eml");

        let raw_text = String::from_utf8(built.raw_eml).unwrap();
        assert!(!raw_text.contains("X-Mailer:"));
        assert!(!raw_text.contains("User-Agent:"));
        assert!(!raw_text.contains("secret-bcc@shadow.invalid"), "Bcc must never appear in MIME headers");
        assert!(raw_text.contains("Cc: <carol@partner.invalid>\r\n"));
        assert!(raw_text.contains("In-Reply-To: <parent-1@partner.invalid>\r\n"));
        assert!(raw_text.contains("+0000\r\n"));
        assert!(built.message_id.ends_with("@example.invalid>"));
        assert_eq!(built.stripped_attachments, 1);
        assert!(!raw_text.contains("R1BTX0RBVEE")); // base64("GPS_DATA") absent
    }
}
