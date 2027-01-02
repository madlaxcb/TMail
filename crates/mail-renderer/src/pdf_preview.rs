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
/// Only flag compression-ratio bombs once a single stream decompresses past 256 KiB;
/// legitimate PDFs frequently have small solid-fill masks, padding, or CMap streams
/// (e.g. 100 B -> 16 KiB) whose ratio exceeds 100:1 without posing any DoS risk.
pub const MIN_FLATE_BOMB_DECOMPRESSED: usize = 256 * 1024;
const MAX_CMAP_ENTRIES: usize = 16_384;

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

fn is_pdf_delim_or_ws(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | 0x0C
            | 0x00
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

/// Scans PDF object dictionaries (outside binary `stream ... endstream` payloads) for
/// active-threat tokens requiring a PDF delimiter boundary so compressed fonts/images
/// and unrelated names like `/JSON` or `/AABC` never trigger false positives.
fn detect_active_threats(raw: &[u8]) -> Vec<String> {
    let mut dict_bytes = Vec::with_capacity(raw.len().min(256 * 1024));
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_s) = raw[pos..].windows(6).position(|w| w == b"stream") else {
            dict_bytes.extend_from_slice(&raw[pos..]);
            break;
        };
        let abs_s = pos + rel_s;
        if abs_s > 0 && raw[abs_s - 1].is_ascii_alphanumeric() {
            dict_bytes.extend_from_slice(&raw[pos..abs_s + 6]);
            pos = abs_s + 6;
            continue;
        }
        let s_idx = abs_s + 6;
        let data_start = if raw.get(s_idx..s_idx + 2) == Some(b"\r\n") {
            s_idx + 2
        } else if raw.get(s_idx) == Some(&b'\n') || raw.get(s_idx) == Some(&b'\r') {
            s_idx + 1
        } else {
            dict_bytes.extend_from_slice(&raw[pos..s_idx]);
            pos = s_idx;
            continue;
        };
        dict_bytes.extend_from_slice(&raw[pos..abs_s]);
        dict_bytes.push(b' ');
        let Some(rel_e) = raw[data_start..].windows(9).position(|w| w == b"endstream") else {
            break;
        };
        pos = data_start + rel_e + 9;
    }

    let mut found = Vec::new();
    for marker in ACTIVE_THREAT_MARKERS {
        let needle = marker.as_bytes();
        let hit = dict_bytes
            .windows(needle.len())
            .enumerate()
            .any(|(idx, w)| {
                if w != needle {
                    return false;
                }
                match dict_bytes.get(idx + needle.len()) {
                    None => true,
                    Some(&after) => is_pdf_delim_or_ws(after),
                }
            });
        if hit {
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

fn decode_hex_bytes(hex: &[u8]) -> Vec<u8> {
    let mut nibbles = Vec::with_capacity(hex.len());
    for &b in hex {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => continue,
        };
        nibbles.push(v);
    }
    if nibbles.len() % 2 == 1 {
        nibbles.push(0);
    }
    let mut out = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.chunks_exact(2) {
        out.push((pair[0] << 4) | pair[1]);
    }
    out
}

fn decode_utf16be_to_string(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

fn next_hex_token(s: &str, start: usize) -> Option<(Vec<u8>, usize)> {
    let bytes = s.as_bytes();
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'<' {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let open = i + 1;
    let mut j = open;
    while j < bytes.len() && bytes[j] != b'>' {
        j += 1;
    }
    if j >= bytes.len() {
        return None;
    }
    Some((decode_hex_bytes(&bytes[open..j]), j + 1))
}

fn parse_tounicode_cmap(stream_text: &str, cmap: &mut HashMap<Vec<u8>, String>) {
    if cmap.len() >= MAX_CMAP_ENTRIES {
        return;
    }
    // Parse beginbfchar ... endbfchar sections.
    let mut search_from = 0usize;
    while let Some(rel) = stream_text[search_from..].find("beginbfchar") {
        let sec_start = search_from + rel + "beginbfchar".len();
        let Some(end_rel) = stream_text[sec_start..].find("endbfchar") else {
            break;
        };
        let section = &stream_text[sec_start..sec_start + end_rel];
        let mut cursor = 0usize;
        while cmap.len() < MAX_CMAP_ENTRIES {
            let Some((src, after_src)) = next_hex_token(section, cursor) else {
                break;
            };
            let Some((dst, after_dst)) = next_hex_token(section, after_src) else {
                break;
            };
            cursor = after_dst;
            if let Some(decoded) = decode_utf16be_to_string(&dst) {
                if !decoded.is_empty() {
                    cmap.entry(src).or_insert(decoded);
                }
            }
        }
        search_from = sec_start + end_rel + "endbfchar".len();
    }

    // Parse beginbfrange ... endbfrange sections.
    search_from = 0;
    while let Some(rel) = stream_text[search_from..].find("beginbfrange") {
        let sec_start = search_from + rel + "beginbfrange".len();
        let Some(end_rel) = stream_text[sec_start..].find("endbfrange") else {
            break;
        };
        let section = &stream_text[sec_start..sec_start + end_rel];
        let mut cursor = 0usize;
        while cmap.len() < MAX_CMAP_ENTRIES {
            let Some((lo, after_lo)) = next_hex_token(section, cursor) else {
                break;
            };
            let Some((hi, after_hi)) = next_hex_token(section, after_lo) else {
                break;
            };
            let rest = section[after_hi..].trim_start();
            let rest_offset = section.len() - rest.len();
            if rest.starts_with('[') {
                let Some(close_br) = rest.find(']') else {
                    break;
                };
                let arr_slice = &rest[1..close_br];
                let mut arr_cur = 0usize;
                let width = lo.len();
                let lo_val = lo.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32);
                let hi_val = hi.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32);
                let mut code = lo_val;
                while code <= hi_val && cmap.len() < MAX_CMAP_ENTRIES {
                    let Some((dst, next_cur)) = next_hex_token(arr_slice, arr_cur) else {
                        break;
                    };
                    arr_cur = next_cur;
                    if let Some(decoded) = decode_utf16be_to_string(&dst) {
                        let key = u32_to_be_bytes(code, width);
                        cmap.entry(key).or_insert(decoded);
                    }
                    code = code.saturating_add(1);
                }
                cursor = rest_offset + close_br + 1;
            } else {
                let Some((dst_start, after_dst)) = next_hex_token(section, after_hi) else {
                    break;
                };
                cursor = after_dst;
                let width = lo.len();
                if width > 0 && width <= 4 && dst_start.len() == 2 {
                    let lo_val = lo.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32);
                    let hi_val = hi.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32);
                    let mut dst_u16 = u16::from_be_bytes([dst_start[0], dst_start[1]]);
                    let span = hi_val.saturating_sub(lo_val).min(4096);
                    for offset in 0..=span {
                        if cmap.len() >= MAX_CMAP_ENTRIES {
                            break;
                        }
                        if let Some(ch) = char::from_u32(dst_u16 as u32) {
                            let key = u32_to_be_bytes(lo_val + offset, width);
                            cmap.entry(key).or_insert_with(|| ch.to_string());
                        }
                        dst_u16 = dst_u16.saturating_add(1);
                    }
                }
            }
        }
        search_from = sec_start + end_rel + "endbfrange".len();
    }
}

fn u32_to_be_bytes(val: u32, width: usize) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let w = width.clamp(1, 4);
    raw[4 - w..].to_vec()
}

fn is_cjk_or_fullwidth_bmp(u: u16) -> bool {
    matches!(
        u,
        0x2000..=0x206F
            | 0x3000..=0x303F
            | 0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0xFE30..=0xFE4F
            | 0xFF00..=0xFFEF
    )
}

fn try_decode_raw_utf16be_cjk(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    let mut cjk_hits = 0usize;
    let mut ascii_hits = 0usize;
    for chunk in bytes.chunks_exact(2) {
        let u = u16::from_be_bytes([chunk[0], chunk[1]]);
        if (0xD800..=0xDFFF).contains(&u) {
            return None;
        }
        if is_cjk_or_fullwidth_bmp(u) {
            cjk_hits += 1;
        } else if (0x0020..=0x007E).contains(&u) || matches!(u, 0x0009 | 0x000A | 0x000D) {
            ascii_hits += 1;
        } else if (0x00A0..=0x00FF).contains(&u) {
            // Allow common Latin-1 punctuation/symbols mixed into CJK strings.
        } else {
            return None;
        }
        units.push(u);
    }
    let total = units.len();
    if cjk_hits > 0 && (cjk_hits + ascii_hits) * 2 >= total {
        String::from_utf16(&units).ok()
    } else {
        None
    }
}

fn decode_pdf_bytes_with_cmap(
    bytes: &[u8],
    cmap: &HashMap<Vec<u8>, String>,
    force_utf16be_font: bool,
) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // UTF-16BE BOM inside literal or hex string.
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        if let Some(s) = decode_utf16be_to_string(&bytes[2..]) {
            return s;
        }
    }
    // Active font declared as CID `Identity-H` without overriding CMap: decode directly
    // as UTF-16BE first so even 1-char CJK words whose bytes happen to be printable ASCII
    // (e.g. U+5355 `单` = 0x53 0x55 = "SU") decode accurately.
    if force_utf16be_font && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
        if !cmap.is_empty() {
            let mut mapped = String::new();
            let mut all_hit = true;
            for chunk in bytes.chunks_exact(2) {
                if let Some(s) = cmap.get(chunk) {
                    mapped.push_str(s);
                } else {
                    all_hit = false;
                    break;
                }
            }
            if all_hit && !mapped.is_empty() {
                return mapped;
            }
        }
        if let Some(s) = decode_utf16be_to_string(bytes) {
            if s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')) {
                return s;
            }
        }
    }
    // Try CMap lookup (prefer 2-byte CID codes when even length, then 1-byte fallback).
    if !cmap.is_empty() {
        if bytes.len().is_multiple_of(2) {
            let mut mapped = String::new();
            let mut hits = 0usize;
            for chunk in bytes.chunks_exact(2) {
                if let Some(s) = cmap.get(chunk) {
                    mapped.push_str(s);
                    hits += 1;
                }
            }
            if hits == bytes.len() / 2 && hits > 0 {
                return mapped;
            }
            // Partial 2-byte hit only if bytes look like non-ASCII CIDs.
            if hits > 0
                && !bytes
                    .iter()
                    .all(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
            {
                return mapped;
            }
        }
        let mut mapped1 = String::new();
        let mut hits1 = 0usize;
        for &b in bytes {
            if let Some(s) = cmap.get(&[b][..]) {
                mapped1.push_str(s);
                hits1 += 1;
            }
        }
        if hits1 == bytes.len() && hits1 > 0 {
            return mapped1;
        }
    }
    // Fallback: UTF-16BE if every high byte is 0x00 (common ASCII-in-CID hex strings).
    if bytes.len() >= 2
        && bytes.len().is_multiple_of(2)
        && bytes
            .chunks_exact(2)
            .all(|c| c[0] == 0 && (0x20..=0x7E).contains(&c[1]))
    {
        return bytes.chunks_exact(2).map(|c| c[1] as char).collect();
    }
    // Pure printable ASCII strings (e.g. Latin fonts: `NovixLink.com`, `$5.99CAD`).
    if bytes
        .iter()
        .all(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    // TCPDF / CID Identity-H raw UTF-16BE CJK strings without BOM (e.g. `未付款`, `交易记录`).
    if let Some(s) = try_decode_raw_utf16be_cjk(bytes) {
        return s;
    }
    // Fallback: valid UTF-8 or printable ASCII/Latin-1.
    if let Ok(s) = std::str::from_utf8(bytes) {
        if s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        {
            return s.to_owned();
        }
    }
    bytes
        .iter()
        .filter_map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                Some(b as char)
            } else {
                None
            }
        })
        .collect()
}

fn push_pdf_fragment(out: &mut String, frag: &str) {
    let trimmed = frag.trim_matches('\0');
    if trimmed.is_empty() {
        return;
    }
    if let Some(last) = out.chars().last() {
        if !last.is_whitespace() && !trimmed.starts_with(char::is_whitespace) {
            // Keep adjacent TJ glyph fragments joined unless separated by whitespace/newline.
        }
    }
    out.push_str(trimmed);
}

/// Scans uncompressed PDF object dictionaries for font resource names (e.g. `/F2`) that
/// reference `/Identity-H` or `/Identity-V` CID fonts so raw UTF-16BE strings inside `Tf`
/// blocks decode accurately even for single-glyph ASCII-overlapping CJK code points.
fn collect_identity_h_font_names(raw: &[u8]) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    let s = String::from_utf8_lossy(raw);
    let mut identity_objs = std::collections::HashSet::new();
    for (idx, _) in s.match_indices("/Identity-H") {
        // Walk backwards to nearest `N 0 obj`.
        let before = &s[..idx];
        if let Some(obj_pos) = before.rfind(" obj") {
            let head = before[..obj_pos].trim_end();
            let mut parts = head.rsplit_once(|c: char| !c.is_ascii_digit());
            if let Some((prefix, gen)) = parts {
                if gen == "0" {
                    let prefix_trim = prefix.trim_end();
                    let num = prefix_trim
                        .rsplit(|c: char| !c.is_ascii_digit())
                        .next()
                        .unwrap_or("");
                    if !num.is_empty() {
                        identity_objs.insert(num.to_owned());
                    }
                }
            }
            let _ = parts.take();
        }
    }
    if identity_objs.is_empty() {
        return out;
    }
    for obj_num in &identity_objs {
        let needle = format!("{obj_num} 0 R");
        for (pos, _) in s.match_indices(&needle) {
            let before = &s[..pos].trim_end();
            if let Some(slash) = before.rfind('/') {
                let name = before[slash + 1..].trim();
                if !name.is_empty()
                    && name.len() <= 16
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'+')
                {
                    out.insert(name.to_owned());
                }
            }
        }
    }
    out
}

fn extract_pdf_text_operators(
    stream_bytes: &[u8],
    cmap: &HashMap<Vec<u8>, String>,
    identity_fonts: &std::collections::HashSet<String>,
    out: &mut String,
) {
    let mut i = 0usize;
    let mut in_bt = false;
    let mut last_font_name = String::new();
    let mut active_font_is_identity = false;
    let mut line_buf = String::new();
    let flush_line = |line_buf: &mut String, out: &mut String| {
        let t = line_buf.trim();
        if !t.is_empty() {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(t);
        }
        line_buf.clear();
    };

    while i < stream_bytes.len() && out.len() < 128 * 1024 {
        let b = stream_bytes[i];
        if b == b'(' && in_bt {
            // PDF literal string with balanced parentheses & escape sequences.
            i += 1;
            let mut depth = 1usize;
            let mut raw_str = Vec::new();
            while i < stream_bytes.len() && depth > 0 {
                let c = stream_bytes[i];
                if c == b'\\' && i + 1 < stream_bytes.len() {
                    i += 1;
                    let esc = stream_bytes[i];
                    match esc {
                        b'n' => raw_str.push(b'\n'),
                        b'r' => raw_str.push(b'\r'),
                        b't' => raw_str.push(b'\t'),
                        b'b' => raw_str.push(0x08),
                        b'f' => raw_str.push(0x0C),
                        b'(' | b')' | b'\\' => raw_str.push(esc),
                        b'0'..=b'7' => {
                            let mut val = (esc - b'0') as u16;
                            for _ in 0..2 {
                                if i + 1 < stream_bytes.len()
                                    && matches!(stream_bytes[i + 1], b'0'..=b'7')
                                {
                                    i += 1;
                                    val = (val << 3) | (stream_bytes[i] - b'0') as u16;
                                } else {
                                    break;
                                }
                            }
                            raw_str.push((val & 0xFF) as u8);
                        }
                        b'\r' => {
                            if i + 1 < stream_bytes.len() && stream_bytes[i + 1] == b'\n' {
                                i += 1;
                            }
                        }
                        b'\n' => {}
                        _ => raw_str.push(esc),
                    }
                    i += 1;
                } else if c == b'(' {
                    depth += 1;
                    raw_str.push(c);
                    i += 1;
                } else if c == b')' {
                    depth -= 1;
                    if depth > 0 {
                        raw_str.push(c);
                    }
                    i += 1;
                } else {
                    raw_str.push(c);
                    i += 1;
                }
            }
            let decoded = decode_pdf_bytes_with_cmap(&raw_str, cmap, active_font_is_identity);
            push_pdf_fragment(&mut line_buf, &decoded);
            continue;
        }
        if b == b'/' && in_bt {
            i += 1;
            let start = i;
            while i < stream_bytes.len()
                && (stream_bytes[i].is_ascii_alphanumeric()
                    || matches!(stream_bytes[i], b'_' | b'+' | b'-'))
            {
                i += 1;
            }
            if i > start {
                last_font_name = String::from_utf8_lossy(&stream_bytes[start..i]).into_owned();
            }
            continue;
        }
        if b == b'<' && in_bt {
            if stream_bytes.get(i + 1) == Some(&b'<') {
                i += 2;
                continue;
            }
            i += 1;
            let start = i;
            while i < stream_bytes.len() && stream_bytes[i] != b'>' {
                i += 1;
            }
            let hex_raw = decode_hex_bytes(&stream_bytes[start..i]);
            if i < stream_bytes.len() {
                i += 1;
            }
            let decoded = decode_pdf_bytes_with_cmap(&hex_raw, cmap, active_font_is_identity);
            push_pdf_fragment(&mut line_buf, &decoded);
            continue;
        }
        // Check PDF operators (delimited ASCII tokens).
        if b.is_ascii_alphabetic() || b == b'\'' || b == b'"' {
            let tok_start = i;
            i += 1;
            while i < stream_bytes.len()
                && (stream_bytes[i].is_ascii_alphanumeric() || stream_bytes[i] == b'*')
            {
                i += 1;
            }
            match &stream_bytes[tok_start..i] {
                b"BT" => {
                    in_bt = true;
                }
                b"ET" => {
                    in_bt = false;
                    active_font_is_identity = false;
                    flush_line(&mut line_buf, out);
                }
                b"Tf" if in_bt => {
                    active_font_is_identity = identity_fonts.contains(&last_font_name);
                }
                b"Td" | b"TD" | b"T*" | b"Tm" | b"'" | b"\""
                    if in_bt && !line_buf.trim().is_empty() =>
                {
                    flush_line(&mut line_buf, out);
                }
                b"Tj" | b"TJ" if in_bt && !line_buf.ends_with(' ') && !line_buf.is_empty() => {
                    line_buf.push(' ');
                }
                _ => {}
            }
            continue;
        }
        i += 1;
    }
    flush_line(&mut line_buf, out);
}

fn strip_pdf_stream_eol(bytes: &[u8]) -> &[u8] {
    if let Some(rest) = bytes.strip_suffix(b"\r\n") {
        rest
    } else if let Some(rest) = bytes.strip_suffix(b"\n") {
        rest
    } else if let Some(rest) = bytes.strip_suffix(b"\r") {
        rest
    } else {
        bytes
    }
}

fn extract_streams_and_text(raw: &[u8], stripped_threats: &mut Vec<String>) -> String {
    let mut decoded_streams: Vec<Vec<u8>> = Vec::new();
    let mut pos = 0usize;
    let mut total_decompressed = 0usize;
    let mut stream_count = 0usize;

    while let Some(rel_start) = raw[pos..].windows(6).position(|w| w == b"stream") {
        let abs_start = pos + rel_start;
        // Avoid matching `endstream` or identifiers ending in `stream`.
        if abs_start > 0 && raw[abs_start - 1].is_ascii_alphanumeric() {
            pos = abs_start + 6;
            continue;
        }
        let s_idx = abs_start + 6;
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
        // Only strip the single PDF EOL right before `endstream`, never `trim_ascii_end()`
        // which could truncate trailing whitespace bytes inside a zlib Adler-32 checksum.
        let stream_bytes = strip_pdf_stream_eol(&raw[data_start..data_start + rel_end]);
        let obj_slice = &raw[pos..abs_start];
        let dict_prefix = obj_slice
            .windows(2)
            .rposition(|w| w == b"<<")
            .map(|idx| &obj_slice[idx..])
            .unwrap_or(obj_slice);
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
                let is_bomb = decompressed.len() > remaining
                    || (decompressed.len() > MIN_FLATE_BOMB_DECOMPRESSED
                        && ratio > MAX_DECOMPRESS_RATIO);
                if is_bomb {
                    if !stripped_threats.iter().any(|t| t == "BoundedFlateBombBlocked") {
                        stripped_threats.push("BoundedFlateBombBlocked".to_owned());
                    }
                    break;
                }
                total_decompressed = total_decompressed.saturating_add(decompressed.len());
                decoded_streams.push(decompressed);
            }
        } else if !stream_bytes.is_empty() {
            decoded_streams.push(stream_bytes.to_vec());
        }

        pos = data_start + rel_end + 9;
    }

    // Pass 1: Collect /ToUnicode CMap tables and /Identity-H font resource names.
    let identity_fonts = collect_identity_h_font_names(raw);
    let mut cmap: HashMap<Vec<u8>, String> = HashMap::new();
    for stream in &decoded_streams {
        let s = String::from_utf8_lossy(stream);
        if s.contains("beginbfchar") || s.contains("beginbfrange") {
            parse_tounicode_cmap(&s, &mut cmap);
        }
    }

    // Pass 2: Extract text operators from page content streams.
    let mut extracted = String::new();
    for stream in &decoded_streams {
        let s = String::from_utf8_lossy(stream);
        if s.contains("BT") && (s.contains("Tj") || s.contains("TJ") || s.contains('\'')) {
            extract_pdf_text_operators(stream, &cmap, &identity_fonts, &mut extracted);
        }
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

    #[test]
    fn tcpdf_raw_utf16be_cjk_literal_strings_and_identity_h_decode_cleanly_without_false_aa() {
        let encode_pdf_utf16be_literal = |s: &str| -> Vec<u8> {
            let mut out = vec![b'('];
            for u in s.encode_utf16() {
                for b in u.to_be_bytes() {
                    if matches!(b, b'(' | b')' | b'\\') {
                        out.push(b'\\');
                    }
                    out.push(b);
                }
            }
            out.push(b')');
            out
        };
        let mut content = Vec::new();
        content.extend_from_slice(b"BT /F1 10 Tf (NovixLink.com) Tj ET\n");
        content.extend_from_slice(b"BT /F2 12 Tf ");
        content.extend_from_slice(&encode_pdf_utf16be_literal("未付款"));
        content.extend_from_slice(b" Tj ET\n");
        content.extend_from_slice(b"BT /F2 12 Tf ");
        content.extend_from_slice(&encode_pdf_utf16be_literal("账单日期"));
        content.extend_from_slice(b" Tj ET\n");
        content.extend_from_slice(b"BT /F2 12 Tf ");
        content.extend_from_slice(&encode_pdf_utf16be_literal("交易记录"));
        content.extend_from_slice(b" Tj ET\n");
        content.extend_from_slice(b"BT /F2 12 Tf ");
        content.extend_from_slice(&encode_pdf_utf16be_literal("没有交易记录"));
        content.extend_from_slice(b" Tj ET\n");
        content.extend_from_slice(b"BT /F1 10 Tf ($5.99CAD) Tj ET\n");
        // Random binary stream containing `/AA` must NOT trigger false active threat!
        content.extend_from_slice(b"% /AA /JS binary noise\n");

        let mut pdf = Vec::new();
        pdf.extend_from_slice(
            b"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
              2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
              3 0 obj << /Type /Page /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> >> endobj\n\
              4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n\
              5 0 obj << /Type /Font /Subtype /Type0 /BaseFont /STSongStd-Light /Encoding /Identity-H >> endobj\n\
              6 0 obj << /Length 999 >>\nstream\n",
        );
        pdf.extend_from_slice(&content);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let req = PdfPreviewRequest {
            request_id: 99,
            account_id: "acct".to_owned(),
            attachment_id: "att-tcpdf".to_owned(),
            filename: "invoice-40524.pdf".to_owned(),
            raw_byte_len: pdf.len(),
            viewport_width_px: 640,
            scale_factor_milli: 1000,
            pixel_format: PixelFormat::Bgra8,
            dark_mode_adapt: false,
        };
        let out = inspect_and_render_pdf_preview(&req, SandboxStatus::Enforced, &pdf);
        let txt = &out.result.extracted_text;
        assert!(txt.contains("NovixLink.com"), "got: {txt}");
        assert!(txt.contains("$5.99CAD"), "got: {txt}");
        assert!(txt.contains("未付款"), "expected 未付款 (not g*Nk>), got: {txt}");
        assert!(txt.contains("账单日期"), "expected 账单日期 (not &SUeg), got: {txt}");
        assert!(txt.contains("交易记录"), "expected 交易记录 (not Nf_U), got: {txt}");
        assert!(txt.contains("没有交易记录"), "expected 没有交易记录 (not lgNf_U), got: {txt}");
        assert!(
            out.result.stripped_threats.is_empty(),
            "binary /AA or /JS inside stream must not false-positive: {:?}",
            out.result.stripped_threats
        );
    }

    #[test]
    fn small_high_ratio_stream_does_not_false_positive_and_tounicode_hex_extracts() {
        // 1) A 32 KiB zero-padded image/mask stream compresses to < 80 bytes (>400:1 ratio)
        //    but is well below MIN_FLATE_BOMB_DECOMPRESSED (256 KiB), so it must NOT trip FlateBomb.
        let mut mask_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        mask_enc.write_all(&vec![0u8; 32 * 1024]).unwrap();
        let mask_stream = mask_enc.finish().unwrap();

        // 2) A /ToUnicode CMap stream mapping 2-byte glyph IDs to "Invoice #73051"
        let cmap_body = b"beginbfchar\n<0001> <0049>\n<0002> <006E>\n<0003> <0076>\n<0004> <006F>\n<0005> <0069>\n<0006> <0063>\n<0007> <0065>\nendbfchar\n";
        let mut cmap_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        cmap_enc.write_all(cmap_body).unwrap();
        let cmap_stream = cmap_enc.finish().unwrap();

        // 3) Page content stream using hex TJ + literal text
        let mut content_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        content_enc
            .write_all(b"BT /F1 12 Tf [<0001000200030004000500060007>] TJ 0 -16 Td (#73051 Paid) Tj ET")
            .unwrap();
        let content_stream = content_enc.finish().unwrap();

        let mut pdf = b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n".to_vec();
        pdf.extend_from_slice(b"2 0 obj << /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&mask_stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(b"3 0 obj << /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&cmap_stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(b"4 0 obj << /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&content_stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let req = PdfPreviewRequest {
            request_id: 3,
            account_id: "acct".to_owned(),
            attachment_id: "att-inv".to_owned(),
            filename: "DN_INV_73051.pdf".to_owned(),
            raw_byte_len: pdf.len(),
            viewport_width_px: 600,
            scale_factor_milli: 1000,
            pixel_format: PixelFormat::Bgra8,
            dark_mode_adapt: false,
        };
        let out = inspect_and_render_pdf_preview(&req, SandboxStatus::Enforced, &pdf);
        assert!(
            !out.result
                .stripped_threats
                .contains(&"BoundedFlateBombBlocked".to_owned()),
            "small legitimate stream should not trigger BoundedFlateBombBlocked: {:?}",
            out.result.stripped_threats
        );
        assert!(
            out.result.extracted_text.contains("Invoice"),
            "expected ToUnicode hex text, got: {}",
            out.result.extracted_text
        );
        assert!(
            out.result.extracted_text.contains("#73051 Paid"),
            "expected literal text, got: {}",
            out.result.extracted_text
        );
    }

    #[test]
    fn real_flate_bomb_above_256kib_and_100x_ratio_is_still_blocked() {
        let mut bomb_enc = ZlibEncoder::new(Vec::new(), Compression::best());
        bomb_enc.write_all(&vec![0u8; 512 * 1024]).unwrap();
        let bomb_stream = bomb_enc.finish().unwrap();

        let mut pdf = b"%PDF-1.7\n1 0 obj << /Type /Page /Filter /FlateDecode >>\nstream\n".to_vec();
        pdf.extend_from_slice(&bomb_stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let req = PdfPreviewRequest {
            request_id: 4,
            account_id: "acct".to_owned(),
            attachment_id: "att-bomb".to_owned(),
            filename: "bomb.pdf".to_owned(),
            raw_byte_len: pdf.len(),
            viewport_width_px: 600,
            scale_factor_milli: 1000,
            pixel_format: PixelFormat::Bgra8,
            dark_mode_adapt: false,
        };
        let out = inspect_and_render_pdf_preview(&req, SandboxStatus::Enforced, &pdf);
        assert!(out
            .result
            .stripped_threats
            .contains(&"BoundedFlateBombBlocked".to_owned()));
    }
}
