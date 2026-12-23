//! Offline mail importer for common desktop client export formats:
//! - Standard `.eml` files (single, multi-select, or recursive folder walk)
//! - Thunderbird / RFC 4155 `.mbox` / `.mbx` and extensionless mailbox files
//!   (`>From ` unescaping + `X-Mozilla-Status` read/star/deleted flags)
//! - Foxmail 6/7 legacy binary `.box` mailbox archives (`0x10*7 0x11*6 0x53` delimiter)
//!
//! Zero new dependencies; strictly bounded size/depth; skips symlinks.

use std::fs;
use std::path::Path;

const MAX_SINGLE_MESSAGE_BYTES: usize = 50 * 1024 * 1024;
const MAX_TOTAL_IMPORT_BYTES: usize = 512 * 1024 * 1024;
const MAX_DIR_DEPTH: usize = 16;
const MAX_IMPORT_MESSAGES: usize = 25_000;

/// Legacy Foxmail 6/7 `.box` record delimiter (`7 x 0x10`, `6 x 0x11`, `0x53`).
const FOXMAIL_BOX_MAGIC: &[u8] = &[
    0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x53,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    Eml,
    Mbox,
    FoxmailBox,
    Directory,
}

/// One raw RFC 5322 email recovered from an import archive, with optional flag hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedRawMessage {
    pub raw_eml: Vec<u8>,
    pub source_label: String,
    pub is_read_hint: Option<bool>,
    pub is_starred_hint: Option<bool>,
}

/// Detects the import format from path type, extension, or Thunderbird mbox leading header.
pub fn detect_import_format(path: &Path) -> Option<ImportFormat> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if meta.is_dir() {
        return Some(ImportFormat::Directory);
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("eml") => return Some(ImportFormat::Eml),
        Some("mbox") | Some("mbx") => return Some(ImportFormat::Mbox),
        Some("box") => return Some(ImportFormat::FoxmailBox),
        _ => {}
    }
    // Check only the first 64 bytes for extensionless Thunderbird mbox files or `.box`.
    use std::io::Read as _;
    let mut head = [0u8; 64];
    let n = fs::File::open(path).ok()?.read(&mut head).ok()?;
    let head = &head[..n];
    if head.starts_with(b"From ") {
        return Some(ImportFormat::Mbox);
    }
    if head.windows(FOXMAIL_BOX_MAGIC.len()).any(|w| w == FOXMAIL_BOX_MAGIC) {
        return Some(ImportFormat::FoxmailBox);
    }
    None
}

/// Reads and parses all supported mail messages from `path` (file or directory).
pub fn read_import_path(path: &Path) -> Result<(Vec<ImportedRawMessage>, Vec<String>), String> {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let mut total_bytes = 0usize;
    collect_path(path, 0, &mut out, &mut errors, &mut total_bytes)?;
    Ok((out, errors))
}

fn collect_path(
    path: &Path,
    depth: usize,
    out: &mut Vec<ImportedRawMessage>,
    errors: &mut Vec<String>,
    total_bytes: &mut usize,
) -> Result<(), String> {
    if depth > MAX_DIR_DEPTH {
        return Err(format!("Import directory depth exceeded {MAX_DIR_DEPTH}"));
    }
    if out.len() >= MAX_IMPORT_MESSAGES {
        return Ok(());
    }
    let Some(fmt) = detect_import_format(path) else {
        return Ok(());
    };
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("import")
        .to_owned();

    match fmt {
        ImportFormat::Directory => {
            let entries = fs::read_dir(path)
                .map_err(|e| format!("read dir `{}` failed: {e}", path.display()))?;
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for child in paths {
                if out.len() >= MAX_IMPORT_MESSAGES || *total_bytes >= MAX_TOTAL_IMPORT_BYTES {
                    break;
                }
                if let Err(e) = collect_path(&child, depth + 1, out, errors, total_bytes) {
                    if errors.len() < 20 {
                        errors.push(e);
                    }
                }
            }
        }
        ImportFormat::Eml => {
            let file_len = fs::metadata(path)
                .map_err(|e| format!("stat `{}` failed: {e}", path.display()))?
                .len();
            if file_len == 0 {
                return Ok(());
            }
            if file_len > MAX_SINGLE_MESSAGE_BYTES as u64 {
                errors.push(format!("Skipped oversized .eml `{label}` (> 50 MiB)"));
                return Ok(());
            }
            if (*total_bytes as u64).saturating_add(file_len) > MAX_TOTAL_IMPORT_BYTES as u64 {
                errors.push(format!("Skipped `{label}` (would exceed 512 MiB import quota)"));
                return Ok(());
            }
            let bytes = fs::read(path)
                .map_err(|e| format!("read `{}` failed: {e}", path.display()))?;
            *total_bytes = total_bytes.saturating_add(bytes.len());
            out.push(ImportedRawMessage {
                raw_eml: bytes,
                source_label: label,
                is_read_hint: None,
                is_starred_hint: None,
            });
        }
        ImportFormat::Mbox => {
            let remaining = MAX_TOTAL_IMPORT_BYTES.saturating_sub(*total_bytes);
            let file_len = fs::metadata(path)
                .map_err(|e| format!("stat `{}` failed: {e}", path.display()))?
                .len();
            if file_len > remaining as u64 {
                errors.push(format!("Skipped oversized .mbox `{label}` (exceeds remaining import quota)"));
                return Ok(());
            }
            let bytes = fs::read(path)
                .map_err(|e| format!("read `{}` failed: {e}", path.display()))?;
            let parsed = parse_mbox_bytes(&bytes, &label);
            for msg in parsed {
                if out.len() >= MAX_IMPORT_MESSAGES || *total_bytes >= MAX_TOTAL_IMPORT_BYTES {
                    break;
                }
                *total_bytes = total_bytes.saturating_add(msg.raw_eml.len());
                out.push(msg);
            }
        }
        ImportFormat::FoxmailBox => {
            let remaining = MAX_TOTAL_IMPORT_BYTES.saturating_sub(*total_bytes);
            let file_len = fs::metadata(path)
                .map_err(|e| format!("stat `{}` failed: {e}", path.display()))?
                .len();
            if file_len > remaining as u64 {
                errors.push(format!("Skipped oversized .box `{label}` (exceeds remaining import quota)"));
                return Ok(());
            }
            let bytes = fs::read(path)
                .map_err(|e| format!("read `{}` failed: {e}", path.display()))?;
            let parsed = parse_foxmail_box_bytes(&bytes, &label);
            for msg in parsed {
                if out.len() >= MAX_IMPORT_MESSAGES || *total_bytes >= MAX_TOTAL_IMPORT_BYTES {
                    break;
                }
                *total_bytes = total_bytes.saturating_add(msg.raw_eml.len());
                out.push(msg);
            }
        }
    }
    Ok(())
}

/// Parses RFC 4155 / Thunderbird mbox bytes, unescaping `>From ` lines and honoring
/// `X-Mozilla-Status` (`0x0001` Read, `0x0004` Flagged/Starred, `0x0008` Deleted -> skip).
pub fn parse_mbox_bytes(data: &[u8], source_label: &str) -> Vec<ImportedRawMessage> {
    let mut messages = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut in_msg = false;
    let mut msg_idx = 0usize;

    let flush = |buf: &mut Vec<u8>, idx: &mut usize, out: &mut Vec<ImportedRawMessage>| {
        if buf.is_empty() || buf.len() > MAX_SINGLE_MESSAGE_BYTES {
            buf.clear();
            return;
        }
        let (is_read, is_starred, is_deleted) = parse_x_mozilla_status(buf);
        if is_deleted {
            buf.clear();
            return;
        }
        *idx += 1;
        out.push(ImportedRawMessage {
            raw_eml: std::mem::take(buf),
            source_label: format!("{source_label}#{idx}"),
            is_read_hint: is_read,
            is_starred_hint: is_starred,
        });
    };

    let mut pos = 0usize;
    while pos < data.len() {
        let nl = data[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| pos + rel + 1)
            .unwrap_or(data.len());
        let line = &data[pos..nl];
        pos = nl;

        let is_separator = line.starts_with(b"From ")
            && (!in_msg || current.ends_with(b"\n\n") || current.ends_with(b"\r\n\r\n") || current.is_empty());
        if is_separator {
            if in_msg {
                // Trim trailing blank separator line added by mbox framing.
                if current.ends_with(b"\r\n\r\n") {
                    current.truncate(current.len() - 2);
                } else if current.ends_with(b"\n\n") {
                    current.truncate(current.len() - 1);
                }
                flush(&mut current, &mut msg_idx, &mut messages);
            }
            in_msg = true;
            continue;
        }

        if !in_msg {
            continue;
        }
        // RFC 4155 `>From ` unescaping (also handles `>>From ` -> `>From `).
        if let Some(unescaped) = unescape_mbox_from_line(line) {
            current.extend_from_slice(unescaped);
        } else {
            current.extend_from_slice(line);
        }
    }

    if in_msg {
        flush(&mut current, &mut msg_idx, &mut messages);
    }
    messages
}

fn unescape_mbox_from_line(line: &[u8]) -> Option<&[u8]> {
    let mut i = 0usize;
    while i < line.len() && line[i] == b'>' {
        i += 1;
    }
    if i > 0 && line[i..].starts_with(b"From ") {
        Some(&line[1..])
    } else {
        None
    }
}

fn parse_x_mozilla_status(raw: &[u8]) -> (Option<bool>, Option<bool>, bool) {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len().min(8192));
    let hdr_text = String::from_utf8_lossy(&raw[..header_end]);
    for line in hdr_text.lines() {
        let low = line.to_ascii_lowercase();
        if let Some(val) = low.strip_prefix("x-mozilla-status:") {
            let trimmed = val.trim().trim_start_matches("0x");
            if let Ok(flags) = u32::from_str_radix(trimmed, 16) {
                let read = (flags & 0x0001) != 0;
                let starred = (flags & 0x0004) != 0;
                let deleted = (flags & 0x0008) != 0;
                return (Some(read), Some(starred), deleted);
            }
        }
    }
    (None, None, false)
}

/// Parses Foxmail 6/7 legacy `.box` archive bytes by splitting on `FOXMAIL_BOX_MAGIC`
/// and locating the start of each embedded RFC 5322 header block.
pub fn parse_foxmail_box_bytes(data: &[u8], source_label: &str) -> Vec<ImportedRawMessage> {
    let mut out = Vec::new();
    let mut positions = Vec::new();
    let mut cursor = 0usize;
    while cursor + FOXMAIL_BOX_MAGIC.len() <= data.len() {
        if let Some(rel) = data[cursor..]
            .windows(FOXMAIL_BOX_MAGIC.len())
            .position(|w| w == FOXMAIL_BOX_MAGIC)
        {
            positions.push(cursor + rel);
            cursor += rel + FOXMAIL_BOX_MAGIC.len();
        } else {
            break;
        }
    }

    for (idx, start) in positions.iter().enumerate() {
        let payload_start = start + FOXMAIL_BOX_MAGIC.len();
        let payload_end = positions
            .get(idx + 1)
            .copied()
            .unwrap_or(data.len());
        if payload_start >= payload_end {
            continue;
        }
        let chunk = &data[payload_start..payload_end];
        let Some(rfc_start) = find_rfc5322_start(chunk) else {
            continue;
        };
        let raw = &chunk[rfc_start..];
        if raw.len() < 16 || raw.len() > MAX_SINGLE_MESSAGE_BYTES {
            continue;
        }
        out.push(ImportedRawMessage {
            raw_eml: raw.to_vec(),
            source_label: format!("{source_label}#{}", idx + 1),
            is_read_hint: None,
            is_starred_hint: None,
        });
    }
    out
}

fn find_rfc5322_start(chunk: &[u8]) -> Option<usize> {
    let prefixes: &[&[u8]] = &[
        b"Received:",
        b"Return-Path:",
        b"From:",
        b"To:",
        b"Date:",
        b"Subject:",
        b"Message-ID:",
        b"Message-Id:",
        b"MIME-Version:",
        b"Content-Type:",
        b"X-",
    ];
    let limit = chunk.len().min(512);
    for pos in 0..limit {
        if pos == 0 || chunk[pos - 1] == b'\n' || chunk[pos - 1] == 0x00 || chunk[pos - 1] == 0x53 {
            let slice = &chunk[pos..];
            if prefixes.iter().any(|p| {
                slice.len() >= p.len() && slice[..p.len()].eq_ignore_ascii_case(p)
            }) {
                return Some(pos);
            }
        }
    }
    None
}

/// Lightweight RFC 5322 header summary extracted during offline mail import.
#[derive(Debug, Clone, Default)]
pub struct ImportedMessageMeta {
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references_header: Option<String>,
    pub subject: String,
    pub sender_name: String,
    pub sender_address: String,
    pub recipients: Vec<String>,
    pub date_header: Option<String>,
    pub preview: String,
    pub has_attachments: bool,
}

/// Extracts basic unfolded RFC 5322 headers (including UTF-8 RFC 2047 `=?...?B?...?=` / `?Q?...?=`)
/// without network I/O. Full MIME/GBK/HTML rendering runs inside the sandboxed worker on open.
pub fn parse_import_meta(raw: &[u8]) -> ImportedMessageMeta {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, i + 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, i + 2)))
        .unwrap_or((raw.len().min(16_384), raw.len()));
    let hdr_raw = String::from_utf8_lossy(&raw[..split.0]);
    let body_raw = if split.1 < raw.len() {
        String::from_utf8_lossy(&raw[split.1..raw.len().min(split.1 + 4096)])
    } else {
        std::borrow::Cow::Borrowed("")
    };

    // Unfold folded header lines (CRLF/LF followed by SP/HTAB).
    let mut unfolded: Vec<(String, String)> = Vec::new();
    for line in hdr_raw.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            unfolded.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }

    let get_hdr = |name: &str| -> Option<String> {
        unfolded
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    let decode_2047 = crate::imap_wire::decode_rfc2047_words;

    let from_raw = get_hdr("from").map(|s| decode_2047(&s)).unwrap_or_default();
    let (sender_name, sender_address) = if let (Some(lt), Some(gt)) = (from_raw.rfind('<'), from_raw.rfind('>')) {
        if lt < gt {
            let name = from_raw[..lt].trim().trim_matches('"').to_owned();
            let addr = from_raw[lt + 1..gt].trim().to_owned();
            (if name.is_empty() { addr.clone() } else { name }, addr)
        } else {
            (from_raw.clone(), from_raw)
        }
    } else {
        (from_raw.clone(), from_raw)
    };

    let subject = get_hdr("subject")
        .map(|s| decode_2047(&s))
        .unwrap_or_else(|| "(No Subject)".to_owned());
    let recipients = get_hdr("to")
        .map(|s| {
            decode_2047(&s)
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let ct_low = get_hdr("content-type").unwrap_or_default().to_ascii_lowercase();
    let has_attachments = ct_low.contains("multipart/mixed")
        || ct_low.contains("multipart/report")
        || body_raw.to_ascii_lowercase().contains("content-disposition: attachment");
    let preview: String = body_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(180)
        .collect();

    ImportedMessageMeta {
        message_id: get_hdr("message-id"),
        in_reply_to: get_hdr("in-reply-to"),
        references_header: get_hdr("references"),
        subject,
        sender_name,
        sender_address,
        recipients,
        date_header: get_hdr("date"),
        preview,
        has_attachments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_thunderbird_mbox_with_from_unescape_and_mozilla_status() {
        let mbox = concat!(
            "From - Mon Dec 20 00:00:00 2026\r\n",
            "X-Mozilla-Status: 0005\r\n", // Read (1) | Flagged (4)
            "From: alice@example.com\r\n",
            "Subject: Hello MBOX\r\n",
            "\r\n",
            ">From the desk of Alice\r\n",
            "\r\n",
            "From - Mon Dec 20 00:01:00 2026\r\n",
            "X-Mozilla-Status: 0009\r\n", // Read (1) | Deleted (8) -> skipped
            "From: bob@example.com\r\n",
            "Subject: Deleted Msg\r\n",
            "\r\n",
            "Bye\r\n",
        );
        let parsed = parse_mbox_bytes(mbox.as_bytes(), "Inbox");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].is_read_hint, Some(true));
        assert_eq!(parsed[0].is_starred_hint, Some(true));
        let body = String::from_utf8_lossy(&parsed[0].raw_eml);
        assert!(body.contains("From the desk of Alice"));
        assert!(!body.contains(">From the desk of Alice"));
    }

    #[test]
    fn parses_foxmail_legacy_box_binary_records() {
        let mut buf = Vec::new();
        buf.extend_from_slice(FOXMAIL_BOX_MAGIC);
        buf.extend_from_slice(b"\x00\x00\x00");
        buf.extend_from_slice(
            b"From: fox@example.cn\r\nTo: me@example.cn\r\nSubject: Foxmail Test\r\n\r\nHello Foxmail!",
        );
        buf.extend_from_slice(FOXMAIL_BOX_MAGIC);
        buf.extend_from_slice(
            b"Date: Mon, 20 Dec 2026 00:00:00 +0800\r\nFrom: two@example.cn\r\nSubject: Second\r\n\r\nBody 2",
        );
        let parsed = parse_foxmail_box_bytes(&buf, "in.box");
        assert_eq!(parsed.len(), 2);
        assert!(String::from_utf8_lossy(&parsed[0].raw_eml).contains("Foxmail Test"));
        assert!(String::from_utf8_lossy(&parsed[1].raw_eml).contains("Second"));
    }
}
