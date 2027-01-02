//! Quota-hardened Sans-IO IMAP4rev1 wire parser & strict-TLS client session.

use crate::tls::{StrictTlsConnector, StrictTlsStream, connect_tcp_with_timeout};
use crate::utf7::{decode_modified_utf7, encode_modified_utf7};
use base64::Engine as _;
use mail_core::domain::{MimePartSummary, MimePlanV1, TlsMode};
use mail_core::presentation::FolderKind;
use std::io::{BufRead, BufReader, Read, Write};
use std::time::Duration;
use zeroize::Zeroizing;

/// Maximum single IMAP response line length (`2 MiB`, accommodates large `* SEARCH` UID lists
/// on real multi-thousand-message mailboxes while remaining strictly bounded against OOM).
pub const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_NESTING_DEPTH: usize = 32;
pub const MAX_METADATA_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RAW_MESSAGE_BYTES: usize = 35 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImapSexp {
    Nil,
    Atom(String),
    Str(Vec<u8>),
    List(Vec<ImapSexp>),
}

impl ImapSexp {
    pub fn as_text(&self) -> Option<String> {
        match self {
            ImapSexp::Nil => None,
            ImapSexp::Atom(s) => Some(s.clone()),
            ImapSexp::Str(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            ImapSexp::List(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapFolderListItem {
    pub raw_name: String,
    pub display_name: String,
    pub delimiter: Option<String>,
    pub kind: FolderKind,
    pub selectable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapSelectState {
    pub exists: u32,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub highest_modseq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapFetchedMetadata {
    pub seq: u32,
    pub uid: u32,
    pub gm_msgid: Option<u64>,
    pub gm_thrid: Option<u64>,
    pub seen: bool,
    pub flagged: bool,
    pub has_flags: bool,
    pub subject: String,
    pub sender_name: String,
    pub sender_address: String,
    pub recipients: Vec<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references_header: Option<String>,
    pub date_epoch_ms: i64,
    pub auth_results_headers: Vec<String>,
    pub mime_plan: MimePlanV1,
    pub has_attachments: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapFetchItem {
    pub seq: u32,
    pub entries: Vec<ImapSexp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImapUntaggedEvent {
    Capability(Vec<String>),
    List(ImapFolderListItem),
    Exists(u32),
    OkCode { code: String, text: String },
    Search(Vec<u32>),
    Fetch(ImapFetchItem),
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImapStatus {
    Ok,
    No,
    Bad,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapResponseBlock {
    pub untagged: Vec<ImapUntaggedEvent>,
    pub tag: Option<String>,
    pub status: Option<ImapStatus>,
    pub text: String,
    pub bytes_read: usize,
}

/// Pure Sans-IO parser for IMAP response blocks with hard frame/line/literal/nesting limits.
pub fn parse_imap_response_quota(input: &[u8]) -> Result<ImapResponseBlock, String> {
    if input.len() > MAX_RAW_MESSAGE_BYTES + MAX_METADATA_FRAME_BYTES {
        return Err("IMAP response buffer exceeds total hard quota".to_owned());
    }
    let mut cursor = 0usize;
    let mut untagged = Vec::new();
    let mut tagged = None;
    let mut status = None;
    let mut final_text = String::new();

    while cursor < input.len() {
        let item = read_wire_item(input, &mut cursor)?;
        if item.is_empty() {
            continue;
        }
        if item.starts_with(b"* ") {
            untagged.push(parse_untagged_item(&item[2..])?);
        } else if item.starts_with(b"+") {
            untagged.push(ImapUntaggedEvent::Other(
                String::from_utf8_lossy(&item).into_owned(),
            ));
        } else {
            let line_str = String::from_utf8_lossy(&item);
            let mut parts = line_str.splitn(3, ' ');
            let t = parts.next().unwrap_or_default();
            let st = parts.next().unwrap_or_default().to_ascii_uppercase();
            let rest = parts.next().unwrap_or_default().trim().to_owned();
            if !t.is_empty() && matches!(st.as_str(), "OK" | "NO" | "BAD") {
                tagged = Some(t.to_owned());
                status = Some(match st.as_str() {
                    "OK" => ImapStatus::Ok,
                    "NO" => ImapStatus::No,
                    _ => ImapStatus::Bad,
                });
                final_text = rest;
                break;
            }
            untagged.push(ImapUntaggedEvent::Other(line_str.into_owned()));
        }
    }

    Ok(ImapResponseBlock {
        untagged,
        tag: tagged,
        status,
        text: final_text,
        bytes_read: cursor,
    })
}

fn read_wire_item(buf: &[u8], cursor: &mut usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let start = *cursor;
        let Some(rel_nl) = buf[start..].iter().position(|&b| b == b'\n') else {
            return Err("incomplete IMAP response line".to_owned());
        };
        if rel_nl > MAX_LINE_BYTES {
            return Err("IMAP response line exceeds 64 KiB limit".to_owned());
        }
        let mut line = &buf[start..start + rel_nl];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if line.contains(&0) {
            return Err("IMAP control line contains forbidden NUL byte".to_owned());
        }
        *cursor = start + rel_nl + 1;
        out.extend_from_slice(line);
        if out.len() > MAX_METADATA_FRAME_BYTES && !out.starts_with(b"* ") {
            return Err("IMAP frame exceeds 4 MiB metadata limit".to_owned());
        }
        if let Some(lit_len) = trailing_literal_len(&out)? {
            let max_allowed = if starts_fetch_or_append(&out) {
                MAX_RAW_MESSAGE_BYTES
            } else {
                MAX_METADATA_FRAME_BYTES
            };
            if lit_len > max_allowed {
                return Err(format!("IMAP literal length {lit_len} exceeds quota {max_allowed}"));
            }
            if buf.len().saturating_sub(*cursor) < lit_len {
                return Err("truncated IMAP literal payload".to_owned());
            }
            out.push(b'\n');
            out.extend_from_slice(&buf[*cursor..*cursor + lit_len]);
            *cursor += lit_len;
            continue;
        }
        break;
    }
    Ok(out)
}

fn starts_fetch_or_append(prefix: &[u8]) -> bool {
    let upper: Vec<u8> = prefix.iter().take(64).map(|b| b.to_ascii_uppercase()).collect();
    upper.windows(5).any(|w| w == b"FETCH")
}

fn trailing_literal_len(line: &[u8]) -> Result<Option<usize>, String> {
    if !line.ends_with(b"}") {
        return Ok(None);
    }
    let Some(open) = line.iter().rposition(|&b| b == b'{') else {
        return Ok(None);
    };
    let inside = std::str::from_utf8(&line[open + 1..line.len() - 1])
        .map_err(|_| "non-UTF8 IMAP literal length".to_owned())?;
    let trimmed = inside.trim_end_matches('+');
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let len = trimmed
        .parse::<usize>()
        .map_err(|_| "IMAP literal integer overflow".to_owned())?;
    Ok(Some(len))
}

fn parse_untagged_item(raw: &[u8]) -> Result<ImapUntaggedEvent, String> {
    // Detect `<seq> FETCH (...)` first using binary-safe prefix scan before UTF-8.
    let head = std::str::from_utf8(&raw[..raw.len().min(64)])
        .unwrap_or_default()
        .to_owned();
    let mut head_parts = head.split_whitespace();
    if let (Some(n_str), Some(kw)) = (head_parts.next(), head_parts.next()) {
        if let Ok(n) = n_str.parse::<u32>() {
            let kw_up = kw.to_ascii_uppercase();
            if kw_up == "FETCH" {
                let paren_pos = raw
                    .iter()
                    .position(|&b| b == b'(')
                    .ok_or_else(|| "FETCH missing opening '('".to_owned())?;
                let mut pos = paren_pos;
                let parsed = parse_sexp(raw, &mut pos, 0)?;
                let entries = match parsed {
                    ImapSexp::List(items) => items,
                    _ => return Err("FETCH body must be list".to_owned()),
                };
                return Ok(ImapUntaggedEvent::Fetch(ImapFetchItem { seq: n, entries }));
            } else if kw_up == "EXISTS" {
                return Ok(ImapUntaggedEvent::Exists(n));
            }
        }
    }

    let line = String::from_utf8_lossy(raw);
    let upper = line.to_ascii_uppercase();
    if upper.starts_with("CAPABILITY ") {
        let caps = line[11..]
            .split_whitespace()
            .map(|s| s.to_ascii_uppercase())
            .collect();
        return Ok(ImapUntaggedEvent::Capability(caps));
    }
    if upper.starts_with("LIST ") {
        return parse_list_line(raw).map(ImapUntaggedEvent::List);
    }
    if upper.starts_with("OK [") {
        if let Some(close) = line.find(']') {
            let code = line[4..close].trim().to_owned();
            let text = line[close + 1..].trim().to_owned();
            return Ok(ImapUntaggedEvent::OkCode { code, text });
        }
    }
    if upper == "SEARCH" || upper.starts_with("SEARCH ") {
        let uids = line[6..]
            .split_whitespace()
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        return Ok(ImapUntaggedEvent::Search(uids));
    }
    Ok(ImapUntaggedEvent::Other(line.into_owned()))
}

fn parse_list_line(raw: &[u8]) -> Result<ImapFolderListItem, String> {
    let mut pos = 5; // skip "LIST "
    skip_ws(raw, &mut pos);
    let attrs_sexp = parse_sexp(raw, &mut pos, 0)?;
    skip_ws(raw, &mut pos);
    let delim_sexp = parse_sexp(raw, &mut pos, 0)?;
    skip_ws(raw, &mut pos);
    let name_sexp = parse_sexp(raw, &mut pos, 0)?;

    let mut attrs: Vec<String> = Vec::new();
    if let ImapSexp::List(items) = attrs_sexp {
        for it in items {
            if let Some(s) = it.as_text() {
                attrs.push(s.to_ascii_lowercase());
            }
        }
    }
    let selectable = !attrs.iter().any(|a| a == "\\noselect");
    let delimiter = delim_sexp.as_text();
    let raw_name = name_sexp
        .as_text()
        .ok_or_else(|| "LIST missing mailbox name".to_owned())?;
    let display_name = decode_modified_utf7(&raw_name).unwrap_or_else(|_| raw_name.clone());
    let kind = infer_folder_kind(&attrs, &display_name);

    Ok(ImapFolderListItem {
        raw_name,
        display_name,
        delimiter,
        kind,
        selectable,
    })
}

fn infer_folder_kind(attrs: &[String], name: &str) -> FolderKind {
    if name.eq_ignore_ascii_case("INBOX") {
        return FolderKind::Inbox;
    }
    if attrs.iter().any(|a| a == "\\sent") || name.contains("Sent") || name.contains("已发送") {
        return FolderKind::Sent;
    }
    if attrs.iter().any(|a| a == "\\drafts") || name.contains("Draft") || name.contains("草稿") {
        return FolderKind::Drafts;
    }
    if attrs.iter().any(|a| a == "\\trash") || name.contains("Trash") || name.contains("已删除") {
        return FolderKind::Trash;
    }
    if attrs.iter().any(|a| a == "\\junk") || name.contains("Spam") || name.contains("垃圾") {
        return FolderKind::Spam;
    }
    if attrs.iter().any(|a| a == "\\archive" || a == "\\all")
        || name.contains("Archive")
        || name.contains("归档")
    {
        return FolderKind::Archive;
    }
    if attrs.iter().any(|a| a == "\\flagged") || name.contains("Starred") || name.contains("星标")
    {
        return FolderKind::Starred;
    }
    FolderKind::Custom
}

fn skip_ws(raw: &[u8], pos: &mut usize) {
    while *pos < raw.len() && matches!(raw[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_sexp(raw: &[u8], pos: &mut usize, depth: usize) -> Result<ImapSexp, String> {
    if depth > MAX_NESTING_DEPTH {
        return Err("IMAP S-expression exceeded MAX_NESTING_DEPTH (32)".to_owned());
    }
    skip_ws(raw, pos);
    if *pos >= raw.len() {
        return Err("unexpected end of IMAP S-expression".to_owned());
    }
    match raw[*pos] {
        b'(' => {
            *pos += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(raw, pos);
                if *pos >= raw.len() {
                    return Err("unclosed '(' in IMAP S-expression".to_owned());
                }
                if raw[*pos] == b')' {
                    *pos += 1;
                    return Ok(ImapSexp::List(items));
                }
                items.push(parse_sexp(raw, pos, depth + 1)?);
            }
        }
        b'"' => {
            *pos += 1;
            let mut out = Vec::new();
            while *pos < raw.len() {
                let b = raw[*pos];
                *pos += 1;
                if b == b'\\' {
                    if *pos >= raw.len() {
                        return Err("dangling escape inside IMAP quoted string".to_owned());
                    }
                    out.push(raw[*pos]);
                    *pos += 1;
                } else if b == b'"' {
                    return Ok(ImapSexp::Str(out));
                } else {
                    out.push(b);
                }
            }
            Err("unterminated IMAP quoted string".to_owned())
        }
        b'{' => {
            *pos += 1;
            let start = *pos;
            while *pos < raw.len() && raw[*pos] != b'}' {
                *pos += 1;
            }
            if *pos >= raw.len() {
                return Err("unterminated IMAP literal header".to_owned());
            }
            let len_str = std::str::from_utf8(&raw[start..*pos])
                .map_err(|_| "non-UTF8 literal len".to_owned())?
                .trim_end_matches('+');
            let len = len_str
                .parse::<usize>()
                .map_err(|_| "invalid literal length".to_owned())?;
            if len > MAX_RAW_MESSAGE_BYTES {
                return Err("literal exceeds MAX_RAW_MESSAGE_BYTES".to_owned());
            }
            *pos += 1; // '}'
            if *pos < raw.len() && raw[*pos] == b'\r' {
                *pos += 1;
            }
            if *pos < raw.len() && raw[*pos] == b'\n' {
                *pos += 1;
            }
            if raw.len().saturating_sub(*pos) < len {
                return Err("truncated IMAP literal bytes".to_owned());
            }
            let data = raw[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(ImapSexp::Str(data))
        }
        _ => {
            let start = *pos;
            let mut brackets = 0usize;
            while *pos < raw.len() {
                let b = raw[*pos];
                if b == b'[' {
                    brackets += 1;
                    *pos += 1;
                } else if b == b']' && brackets > 0 {
                    brackets -= 1;
                    *pos += 1;
                } else if brackets == 0 && matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b')') {
                    break;
                } else {
                    *pos += 1;
                }
            }
            let atom = String::from_utf8_lossy(&raw[start..*pos]).into_owned();
            if atom.eq_ignore_ascii_case("NIL") {
                Ok(ImapSexp::Nil)
            } else {
                Ok(ImapSexp::Atom(atom))
            }
        }
    }
}

/// Converts a parsed IMAP FETCH item into typed metadata + `MimePlanV1`.
/// Merges split untagged `* <seq> FETCH (...)` responses for the same sequence number
/// (e.g. when Gmail/163/Exchange emit `FLAGS (\Seen)` on a separate line from `UID`).
pub fn merge_split_fetch_events(events: Vec<ImapUntaggedEvent>) -> Vec<ImapFetchItem> {
    let mut by_seq: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    let mut out: Vec<ImapFetchItem> = Vec::new();
    for ev in events {
        if let ImapUntaggedEvent::Fetch(mut item) = ev {
            if let Some(&idx) = by_seq.get(&item.seq) {
                out[idx].entries.append(&mut item.entries);
            } else {
                let idx = out.len();
                by_seq.insert(item.seq, idx);
                out.push(item);
            }
        }
    }
    out
}

pub fn decode_fetch_metadata(item: &ImapFetchItem) -> Result<ImapFetchedMetadata, String> {
    let mut uid = 0u32;
    let mut gm_msgid = None;
    let mut gm_thrid = None;
    let mut seen = false;
    let mut flagged = false;
    let mut has_flags = false;
    let mut subject = String::new();
    let mut sender_name = String::new();
    let mut sender_address = String::new();
    let mut recipients = Vec::new();
    let mut message_id = None;
    let mut in_reply_to = None;
    let mut references_header = None;
    let mut date_epoch_ms = 0i64;
    let mut auth_results_headers = Vec::new();
    let mut mime_plan = MimePlanV1 {
        version: 1,
        has_html: false,
        has_plain: true,
        parts: Vec::new(),
    };

    let mut i = 0usize;
    while i + 1 < item.entries.len() {
        let key = item.entries[i]
            .as_text()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let val = &item.entries[i + 1];
        match key.as_str() {
            "UID" => {
                uid = val
                    .as_text()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
            }
            "X-GM-MSGID" => {
                gm_msgid = val.as_text().and_then(|s| s.parse::<u64>().ok());
            }
            "X-GM-THRID" => {
                gm_thrid = val.as_text().and_then(|s| s.parse::<u64>().ok());
            }
            "FLAGS" => {
                if let ImapSexp::List(flags) = val {
                    has_flags = true;
                    for f in flags {
                        let s = f.as_text().unwrap_or_default().to_ascii_lowercase();
                        if s == "\\seen" {
                            seen = true;
                        } else if s == "\\flagged" {
                            flagged = true;
                        }
                    }
                }
            }
            "INTERNALDATE" => {
                if let Some(ds) = val.as_text() {
                    if let Some(ms) = parse_imap_or_rfc2822_date_ms(&ds) {
                        date_epoch_ms = ms;
                    }
                }
            }
            "ENVELOPE" => {
                if let ImapSexp::List(env) = val {
                    if date_epoch_ms == 0 {
                        if let Some(d) = env.first().and_then(ImapSexp::as_text) {
                            if let Some(ms) = parse_imap_or_rfc2822_date_ms(&d) {
                                date_epoch_ms = ms;
                            }
                        }
                    }
                    if let Some(s) = env.get(1).and_then(ImapSexp::as_text) {
                        subject = decode_rfc2047_words(&s);
                    }
                    if let Some((name, addr)) = env.get(2).and_then(extract_first_address) {
                        sender_name = decode_rfc2047_words(&name);
                        sender_address = addr;
                    }
                    if let Some(ImapSexp::List(to_list)) = env.get(5) {
                        for entry in to_list {
                            if let Some((_, addr)) = extract_single_addr_tuple(entry) {
                                recipients.push(addr);
                            }
                        }
                    }
                    in_reply_to = env
                        .get(8)
                        .and_then(ImapSexp::as_text)
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty());
                    message_id = env
                        .get(9)
                        .and_then(ImapSexp::as_text)
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty());
                }
            }
            "BODYSTRUCTURE" | "BODY" => {
                let mut plan = MimePlanV1 {
                    version: 1,
                    has_html: false,
                    has_plain: false,
                    parts: Vec::new(),
                };
                parse_bodystructure_node(val, "1", 0, &mut plan)?;
                mime_plan = plan;
            }
            k if k.starts_with("BODY[HEADER") => {
                if let Some(hdr_text) = val.as_text() {
                    let (refs, auths) = extract_selected_headers(&hdr_text);
                    if references_header.is_none() {
                        references_header = refs;
                    }
                    auth_results_headers.extend(auths);
                }
            }
            _ => {}
        }
        i += 2;
    }

    if uid == 0 {
        return Err(format!("FETCH seq {} missing UID", item.seq));
    }
    if sender_name.is_empty() {
        sender_name = sender_address.clone();
    }
    let has_attachments = mime_plan.parts.iter().any(|p| p.is_attachment);

    Ok(ImapFetchedMetadata {
        seq: item.seq,
        uid,
        gm_msgid,
        gm_thrid,
        seen,
        flagged,
        has_flags,
        subject,
        sender_name,
        sender_address,
        recipients,
        message_id,
        in_reply_to,
        references_header,
        date_epoch_ms,
        auth_results_headers,
        mime_plan,
        has_attachments,
    })
}

fn extract_first_address(sexp: &ImapSexp) -> Option<(String, String)> {
    match sexp {
        ImapSexp::List(list) => list.first().and_then(extract_single_addr_tuple),
        _ => None,
    }
}

fn extract_single_addr_tuple(sexp: &ImapSexp) -> Option<(String, String)> {
    let ImapSexp::List(parts) = sexp else {
        return None;
    };
    let name = parts.first().and_then(ImapSexp::as_text).unwrap_or_default();
    let mailbox = parts.get(2).and_then(ImapSexp::as_text).unwrap_or_default();
    let host = parts.get(3).and_then(ImapSexp::as_text).unwrap_or_default();
    if mailbox.is_empty() || host.is_empty() {
        return None;
    }
    Some((name, format!("{mailbox}@{host}")))
}

fn parse_bodystructure_node(
    node: &ImapSexp,
    part_id: &str,
    depth: usize,
    plan: &mut MimePlanV1,
) -> Result<(), String> {
    if depth > MAX_NESTING_DEPTH {
        return Err("BODYSTRUCTURE nesting exceeded limit".to_owned());
    }
    let ImapSexp::List(items) = node else {
        return Ok(());
    };
    if items.is_empty() {
        return Ok(());
    }
    if matches!(items[0], ImapSexp::List(_)) {
        // Multipart body: child lists followed by subtype atom.
        let mut child_idx = 0usize;
        for it in items {
            if matches!(it, ImapSexp::List(_)) {
                child_idx += 1;
                let sub_id = format!("{part_id}.{child_idx}");
                parse_bodystructure_node(it, &sub_id, depth + 1, plan)?;
            } else {
                break;
            }
        }
        return Ok(());
    }

    let media_type = items
        .first()
        .and_then(ImapSexp::as_text)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let subtype = items
        .get(1)
        .and_then(ImapSexp::as_text)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let full_mime = format!("{media_type}/{subtype}");
    if full_mime == "text/plain" {
        plan.has_plain = true;
    } else if full_mime == "text/html" {
        plan.has_html = true;
    }

    let mut filename = extract_param_name(items.get(2));
    if filename.is_none() {
        filename = extract_disposition_filename(items.get(8));
    }
    let size_bytes = items
        .get(6)
        .and_then(ImapSexp::as_text)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let disp_attach = has_attachment_disposition(items.get(8));
    let is_attachment = disp_attach || (filename.is_some() && !full_mime.starts_with("text/"));

    plan.parts.push(MimePartSummary {
        part_id: part_id.to_owned(),
        content_type: full_mime,
        filename: filename.map(|s| decode_rfc2047_words(&s)),
        size_bytes,
        is_attachment,
    });
    Ok(())
}

fn extract_param_name(params: Option<&ImapSexp>) -> Option<String> {
    let Some(ImapSexp::List(list)) = params else {
        return None;
    };
    let mut idx = 0usize;
    while idx + 1 < list.len() {
        let k = list[idx].as_text().unwrap_or_default();
        if k.eq_ignore_ascii_case("name") || k.eq_ignore_ascii_case("filename") {
            return list[idx + 1].as_text();
        }
        idx += 2;
    }
    None
}

fn extract_disposition_filename(disp: Option<&ImapSexp>) -> Option<String> {
    let Some(ImapSexp::List(list)) = disp else {
        return None;
    };
    extract_param_name(list.get(1))
}

fn has_attachment_disposition(disp: Option<&ImapSexp>) -> bool {
    let Some(ImapSexp::List(list)) = disp else {
        return false;
    };
    list.first()
        .and_then(ImapSexp::as_text)
        .is_some_and(|s| s.eq_ignore_ascii_case("attachment"))
}

fn extract_selected_headers(raw: &str) -> (Option<String>, Vec<String>) {
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed_end = line.trim_end_matches('\r');
        if (trimmed_end.starts_with(' ') || trimmed_end.starts_with('\t')) && !lines.is_empty() {
            if let Some(last) = lines.last_mut() {
                last.push('\n');
                last.push_str(trimmed_end);
            }
        } else if !trimmed_end.is_empty() {
            lines.push(trimmed_end.to_owned());
        }
    }

    let mut refs = None;
    let mut auths = Vec::new();
    for unfolded in lines {
        if let Some((name, val)) = unfolded.split_once(':') {
            if name.trim().eq_ignore_ascii_case("references") && refs.is_none() {
                refs = Some(val.trim().to_owned());
            } else if name.trim().eq_ignore_ascii_case("authentication-results") {
                auths.push(val.trim().to_owned());
            }
        }
    }
    (refs, auths)
}

/// RFC 2047 encoded-word decoder (`=?charset?B?...?=` and `=?charset?Q?...?=`).
///
/// Properly locates the closing `?=` *after* the `?charset?enc?` header so Q-encoded
/// payloads starting with `=XX` (e.g. `=?UTF-8?Q?=E9=9A=90...?=`) are never truncated at
/// the `?Q?=` boundary, and coalesces adjacent same-charset encoded-word bytes so
/// multi-byte UTF-8 characters split across encoded words decode cleanly.
pub fn decode_rfc2047_words(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut pending_charset: Option<String> = None;
    let mut pending_bytes: Vec<u8> = Vec::new();

    let flush_pending = |out: &mut String,
                         pending_charset: &mut Option<String>,
                         pending_bytes: &mut Vec<u8>| {
        if pending_bytes.is_empty() {
            *pending_charset = None;
            return;
        }
        let cs = pending_charset.take().unwrap_or_default();
        if cs.eq_ignore_ascii_case("iso-8859-1") || cs.eq_ignore_ascii_case("latin1") {
            for &b in pending_bytes.iter() {
                out.push(char::from(b));
            }
        } else {
            out.push_str(&String::from_utf8_lossy(pending_bytes));
        }
        pending_bytes.clear();
    };

    while let Some(start) = rest.find("=?") {
        let prefix = &rest[..start];
        let only_ws_between = pending_charset.is_some() && prefix.chars().all(char::is_whitespace);
        if !only_ws_between {
            flush_pending(&mut out, &mut pending_charset, &mut pending_bytes);
            out.push_str(prefix);
        }

        let after_start = &rest[start + 2..];
        let parsed = (|| -> Option<(&str, &str, &str, usize)> {
            let q1 = after_start.find('?')?;
            let raw_charset = &after_start[..q1];
            let charset = raw_charset.split('*').next().unwrap_or(raw_charset).trim();
            if charset.is_empty() || charset.bytes().any(|b| b.is_ascii_whitespace()) {
                return None;
            }
            let after_q1 = &after_start[q1 + 1..];
            let q2 = after_q1.find('?')?;
            let enc = &after_q1[..q2];
            if !(enc.eq_ignore_ascii_case("B") || enc.eq_ignore_ascii_case("Q")) {
                return None;
            }
            let payload_offset = q1 + 1 + q2 + 1;
            let after_enc = &after_start[payload_offset..];
            let end_rel = after_enc.find("?=")?;
            let payload = &after_enc[..end_rel];
            let consumed = payload_offset + end_rel + 2;
            Some((charset, enc, payload, consumed))
        })();

        if let Some((charset, enc, payload, consumed)) = parsed {
            if let Some(bytes) = decode_rfc2047_bytes(charset, enc, payload) {
                let norm_cs = charset.to_ascii_lowercase();
                if pending_charset.as_deref() != Some(norm_cs.as_str()) {
                    flush_pending(&mut out, &mut pending_charset, &mut pending_bytes);
                    pending_charset = Some(norm_cs);
                }
                pending_bytes.extend_from_slice(&bytes);
                rest = &after_start[consumed..];
                continue;
            }
        }

        flush_pending(&mut out, &mut pending_charset, &mut pending_bytes);
        if only_ws_between {
            out.push_str(prefix);
        }
        out.push_str("=?");
        rest = after_start;
    }

    flush_pending(&mut out, &mut pending_charset, &mut pending_bytes);
    out.push_str(rest);
    out
}

fn decode_rfc2047_bytes(charset: &str, enc: &str, payload: &str) -> Option<Vec<u8>> {
    if !(charset.eq_ignore_ascii_case("utf-8")
        || charset.eq_ignore_ascii_case("utf8")
        || charset.eq_ignore_ascii_case("us-ascii")
        || charset.eq_ignore_ascii_case("ascii")
        || charset.eq_ignore_ascii_case("iso-8859-1")
        || charset.eq_ignore_ascii_case("latin1"))
    {
        return None;
    }
    if enc.eq_ignore_ascii_case("B") {
        let compact: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .ok()
    } else if enc.eq_ignore_ascii_case("Q") {
        let mut out = Vec::with_capacity(payload.len());
        let raw = payload.as_bytes();
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'_' {
                out.push(b' ');
                i += 1;
            } else if raw[i] == b'=' && i + 2 < raw.len() {
                if let Some(byte) = std::str::from_utf8(&raw[i + 1..i + 3])
                    .ok()
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                {
                    out.push(byte);
                    i += 3;
                } else {
                    out.push(b'=');
                    i += 1;
                }
            } else {
                out.push(raw[i]);
                i += 1;
            }
        }
        Some(out)
    } else {
        None
    }
}

/// Parses RFC 3501 INTERNALDATE (`16-Dec-2026 08:00:00 +0000`) or RFC 2822 dates to epoch ms.
pub fn parse_imap_or_rfc2822_date_ms(raw: &str) -> Option<i64> {
    let clean = raw
        .split_once(',')
        .map(|(_, rhs)| rhs)
        .unwrap_or(raw)
        .replace('-', " ");
    let parts: Vec<&str> = clean.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: i64 = parts[0].parse().ok()?;
    let month: i64 = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let mut hms = parts[3].split(':');
    let hour: i64 = hms.next()?.parse().ok()?;
    let min: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next().unwrap_or("0").parse().ok()?;

    let tz_offset_secs = parts.get(4).and_then(|s| parse_tz_offset_secs(s)).unwrap_or(0);
    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3_600 + min * 60 + sec - tz_offset_secs;
    Some(total_secs * 1000)
}

fn parse_tz_offset_secs(tok: &str) -> Option<i64> {
    if tok.eq_ignore_ascii_case("UTC") || tok.eq_ignore_ascii_case("GMT") {
        return Some(0);
    }
    let b = tok.as_bytes();
    if b.len() == 5 && (b[0] == b'+' || b[0] == b'-') && b[1..5].iter().all(u8::is_ascii_digit) {
        let sign = if b[0] == b'-' { -1 } else { 1 };
        let hh: i64 = tok[1..3].parse().ok()?;
        let mm: i64 = tok[3..5].parse().ok()?;
        if hh <= 23 && mm <= 59 {
            return Some(sign * (hh * 3600 + mm * 60));
        }
    }
    None
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Stateful strict-TLS IMAP4rev1 session over `StrictTlsStream`.
pub struct ImapClient {
    stream: BufReader<StrictTlsStream>,
    tag_counter: u64,
    pub bytes_sent: u64,
    pub capabilities: Vec<String>,
}

impl ImapClient {
    /// Connects over strict TLS (`ImplicitTls`) or negotiates mandatory `STARTTLS` before auth.
    pub fn connect(
        connector: &StrictTlsConnector,
        host: &str,
        port: u16,
        tls_mode: TlsMode,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut bytes_sent = 0u64;
        let stream = match tls_mode {
            TlsMode::ImplicitTls => {
                let tls = connector.connect_implicit_tls(host, port, timeout)?;
                let mut reader = BufReader::new(tls);
                let _greeting = read_line_quota(&mut reader)?;
                reader
            }
            TlsMode::StartTls => {
                let tcp = connect_tcp_with_timeout(host, port, timeout)?;
                let mut reader = BufReader::new(tcp);
                let _greeting = read_line_quota(&mut reader)?;
                let stls = b"A0001 STARTTLS\r\n";
                reader
                    .get_mut()
                    .write_all(stls)
                    .and_then(|_| reader.get_mut().flush())
                    .map_err(|e| format!("IMAP pre-STARTTLS write failed: {e}"))?;
                bytes_sent += stls.len() as u64;
                let resp = read_until_tag_quota(&mut reader, "A0001", false)?;
                if resp.status != Some(ImapStatus::Ok) {
                    return Err(format!(
                        "IMAP STARTTLS rejected by `{host}:{port}` (refusing cleartext): {}",
                        resp.text
                    ));
                }
                let tcp_back = reader.into_inner();
                let tls = connector.upgrade_starttls(tcp_back, host, timeout)?;
                BufReader::new(tls)
            }
        };

        let mut client = Self {
            stream,
            tag_counter: 1,
            bytes_sent,
            capabilities: Vec::new(),
        };
        let caps = client.capability()?;
        client.capabilities = caps;
        Ok(client)
    }

    fn next_tag(&mut self) -> String {
        self.tag_counter += 1;
        format!("A{:04}", self.tag_counter)
    }

    fn send_cmd(&mut self, cmd: &str) -> Result<ImapResponseBlock, String> {
        let tag = self.next_tag();
        let line = format!("{tag} {cmd}\r\n");
        self.write_bytes(line.as_bytes())?;
        let resp = read_until_tag_quota(&mut self.stream, &tag, cmd.starts_with("UID FETCH"))?;
        if resp.status != Some(ImapStatus::Ok) {
            return Err(format!("IMAP `{cmd}` failed: {}", resp.text));
        }
        Ok(resp)
    }

    fn write_bytes(&mut self, buf: &[u8]) -> Result<(), String> {
        self.stream
            .get_mut()
            .write_all(buf)
            .and_then(|_| self.stream.get_mut().flush())
            .map_err(|e| format!("IMAP write failed: {e}"))?;
        self.bytes_sent = self.bytes_sent.saturating_add(buf.len() as u64);
        Ok(())
    }

    pub fn capability(&mut self) -> Result<Vec<String>, String> {
        let resp = self.send_cmd("CAPABILITY")?;
        let mut caps = Vec::new();
        for ev in resp.untagged {
            if let ImapUntaggedEvent::Capability(list) = ev {
                caps.extend(list);
            }
        }
        Ok(caps)
    }

    pub fn login(&mut self, username: &str, password: &str) -> Result<(), String> {
        let tag = self.next_tag();
        let cmd = Zeroizing::new(format!(
            "{tag} LOGIN \"{}\" \"{}\"\r\n",
            escape_quoted(username),
            escape_quoted(password)
        ));
        self.write_bytes(cmd.as_bytes())?;
        let resp = read_until_tag_quota(&mut self.stream, &tag, false)?;
        if resp.status != Some(ImapStatus::Ok) {
            return Err(format!("IMAP LOGIN failed: {}", resp.text));
        }
        // Best-effort RFC 2971 IMAP ID required by NetEase 163/126/yeah.net before SELECT INBOX.
        let _ = self.send_cmd("ID (\"name\" \"Tmail\" \"version\" \"2.5\" \"vendor\" \"Tmail\")");
        Ok(())
    }

    pub fn authenticate_xoauth2(
        &mut self,
        username: &str,
        access_token: &str,
    ) -> Result<(), String> {
        let raw = Zeroizing::new(format!("user={username}\x01auth=Bearer {access_token}\x01\x01"));
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()));
        let tag = self.next_tag();
        let cmd = Zeroizing::new(format!("{tag} AUTHENTICATE XOAUTH2 {}\r\n", b64.as_str()));
        self.write_bytes(cmd.as_bytes())?;
        let resp = read_until_tag_quota(&mut self.stream, &tag, false)?;
        if resp.status != Some(ImapStatus::Ok) {
            return Err(format!("IMAP AUTHENTICATE XOAUTH2 failed: {}", resp.text));
        }
        Ok(())
    }

    pub fn list_folders(&mut self) -> Result<Vec<ImapFolderListItem>, String> {
        let resp = self.send_cmd("LIST \"\" \"*\"")?;
        let mut out = Vec::new();
        for ev in resp.untagged {
            if let ImapUntaggedEvent::List(item) = ev {
                out.push(item);
            }
        }
        Ok(out)
    }

    pub fn select_folder(&mut self, raw_mailbox: &str) -> Result<ImapSelectState, String> {
        let encoded = wire_mailbox_name(raw_mailbox);
        let resp = self.send_cmd(&format!("SELECT \"{}\"", escape_quoted(&encoded)))?;
        let mut exists = 0u32;
        let mut uid_validity = 0u32;
        let mut uid_next = 1u32;
        let mut highest_modseq = 0u64;

        for ev in resp.untagged {
            match ev {
                ImapUntaggedEvent::Exists(n) => exists = n,
                ImapUntaggedEvent::OkCode { code, .. } => {
                    let up = code.to_ascii_uppercase();
                    if let Some(v) = up.strip_prefix("UIDVALIDITY ") {
                        uid_validity = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = up.strip_prefix("UIDNEXT ") {
                        uid_next = v.trim().parse().unwrap_or(1);
                    } else if let Some(v) = up.strip_prefix("HIGHESTMODSEQ ") {
                        highest_modseq = v.trim().parse().unwrap_or(0);
                    }
                }
                _ => {}
            }
        }

        Ok(ImapSelectState {
            exists,
            uid_validity,
            uid_next,
            highest_modseq,
        })
    }

    pub fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>, String> {
        let resp = self.send_cmd(&format!("UID SEARCH {criteria}"))?;
        let mut uids = Vec::new();
        for ev in resp.untagged {
            if let ImapUntaggedEvent::Search(mut batch) = ev {
                uids.append(&mut batch);
            }
        }
        Ok(uids)
    }

    /// Fetches only the UIDs for a bounded sequence-number range (`start_seq:end_seq`)
    /// so huge mailboxes (e.g. 50,000+ messages on 163.com) never emit a multi-megabyte
    /// single `* SEARCH ...` line.
    pub fn fetch_seq_range_uids(
        &mut self,
        start_seq: u32,
        end_seq: u32,
    ) -> Result<Vec<u32>, String> {
        if start_seq == 0 || end_seq < start_seq {
            return Ok(Vec::new());
        }
        let resp = self.send_cmd(&format!("FETCH {start_seq}:{end_seq} (UID)"))?;
        let mut uids = Vec::new();
        for ev in resp.untagged {
            if let ImapUntaggedEvent::Fetch(item) = ev {
                let mut i = 0usize;
                while i + 1 < item.entries.len() {
                    if item.entries[i]
                        .as_text()
                        .is_some_and(|k| k.eq_ignore_ascii_case("UID"))
                    {
                        if let Some(u) = item.entries[i + 1]
                            .as_text()
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            uids.push(u);
                            break;
                        }
                    }
                    i += 2;
                }
            }
        }
        Ok(uids)
    }

    /// Fetches `(UID, seen, flagged, has_flags)` for a bounded sequence-number range so
    /// both bulk backfill and incremental sync can reconcile server flags with zero extra RTTs.
    pub fn fetch_seq_range_uid_flags(
        &mut self,
        start_seq: u32,
        end_seq: u32,
    ) -> Result<Vec<(u32, u32, bool, bool, bool)>, String> {
        if start_seq == 0 || end_seq < start_seq {
            return Ok(Vec::new());
        }
        let resp = self.send_cmd(&format!("FETCH {start_seq}:{end_seq} (UID FLAGS)"))?;
        let merged = merge_split_fetch_events(resp.untagged);
        let mut out = Vec::with_capacity(merged.len());
        for item in merged {
            let mut uid = 0u32;
            let mut seen = false;
            let mut flagged = false;
            let mut has_flags = false;
            let mut i = 0usize;
            while i + 1 < item.entries.len() {
                let key = item.entries[i]
                    .as_text()
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                match key.as_str() {
                    "UID" => {
                        if let Some(u) = item.entries[i + 1]
                            .as_text()
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            uid = u;
                        }
                    }
                    "FLAGS" => {
                        if let ImapSexp::List(flags) = &item.entries[i + 1] {
                            has_flags = true;
                            for f in flags {
                                let s = f.as_text().unwrap_or_default().to_ascii_lowercase();
                                if s == "\\seen" {
                                    seen = true;
                                } else if s == "\\flagged" {
                                    flagged = true;
                                }
                            }
                        }
                    }
                    _ => {}
                }
                i += 2;
            }
            if uid != 0 {
                out.push((item.seq, uid, seen, flagged, has_flags));
            }
        }
        Ok(out)
    }

    pub fn fetch_uid_metadata_batch(
        &mut self,
        uids: &[u32],
        is_gmail: bool,
    ) -> Result<Vec<ImapFetchedMetadata>, String> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let seq_set: Vec<String> = uids.iter().map(u32::to_string).collect();
        let gmail_ext = if is_gmail { " X-GM-MSGID X-GM-THRID" } else { "" };
        let cmd = format!(
            "UID FETCH {} (UID FLAGS INTERNALDATE{} ENVELOPE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (REFERENCES AUTHENTICATION-RESULTS)])",
            seq_set.join(","),
            gmail_ext
        );
        let resp = self.send_cmd(&cmd)?;
        let merged = merge_split_fetch_events(resp.untagged);
        let mut out = Vec::with_capacity(merged.len());
        for item in merged {
            if item.entries.windows(2).any(|w| {
                w[0].as_text()
                    .is_some_and(|k| k.eq_ignore_ascii_case("UID"))
            }) {
                out.push(decode_fetch_metadata(&item)?);
            }
        }
        Ok(out)
    }

    pub fn fetch_uid_raw_eml(&mut self, uid: u32) -> Result<Vec<u8>, String> {
        let resp = self.send_cmd(&format!("UID FETCH {uid} (UID BODY.PEEK[])"))?;
        for ev in resp.untagged {
            if let ImapUntaggedEvent::Fetch(item) = ev {
                let mut i = 0;
                while i + 1 < item.entries.len() {
                    let key = item.entries[i]
                        .as_text()
                        .unwrap_or_default()
                        .to_ascii_uppercase();
                    if key == "BODY[]" {
                        if let ImapSexp::Str(bytes) = &item.entries[i + 1] {
                            return Ok(bytes.clone());
                        }
                    }
                    i += 2;
                }
            }
        }
        Err(format!("IMAP UID {uid} did not return BODY[] payload"))
    }

    pub fn uid_store_flag(
        &mut self,
        uid: u32,
        add: bool,
        flag: &str,
    ) -> Result<(), String> {
        let op = if add { "+FLAGS.SILENT" } else { "-FLAGS.SILENT" };
        let _ = self.send_cmd(&format!("UID STORE {uid} {op} ({flag})"))?;
        Ok(())
    }

    pub fn uid_move_to(&mut self, uid: u32, dest_mailbox: &str) -> Result<(), String> {
        let encoded = wire_mailbox_name(dest_mailbox);
        if self.capabilities.iter().any(|c| c == "MOVE") {
            let _ = self.send_cmd(&format!("UID MOVE {uid} \"{}\"", escape_quoted(&encoded)))?;
            return Ok(());
        }
        let _ = self.send_cmd(&format!("UID COPY {uid} \"{}\"", escape_quoted(&encoded)))?;
        self.uid_store_flag(uid, true, "\\Deleted")?;
        let _ = self.send_cmd("EXPUNGE")?;
        Ok(())
    }

    pub fn uid_delete(&mut self, uid: u32) -> Result<(), String> {
        self.uid_store_flag(uid, true, "\\Deleted")?;
        let _ = self.send_cmd("EXPUNGE")?;
        Ok(())
    }

    pub fn append_message(
        &mut self,
        mailbox: &str,
        flags: &str,
        raw_eml: &[u8],
    ) -> Result<(), String> {
        let encoded = wire_mailbox_name(mailbox);
        let tag = self.next_tag();
        let header = format!(
            "{tag} APPEND \"{}\" ({flags}) {{{}}}\r\n",
            escape_quoted(&encoded),
            raw_eml.len()
        );
        self.write_bytes(header.as_bytes())?;
        let cont = read_line_quota(&mut self.stream)?;
        if !cont.starts_with(b"+") {
            return Err(format!(
                "IMAP APPEND expected '+' continuation, got: {}",
                String::from_utf8_lossy(&cont)
            ));
        }
        self.write_bytes(raw_eml)?;
        self.write_bytes(b"\r\n")?;
        let resp = read_until_tag_quota(&mut self.stream, &tag, false)?;
        if resp.status != Some(ImapStatus::Ok) {
            return Err(format!("IMAP APPEND failed: {}", resp.text));
        }
        Ok(())
    }

    /// Runs one bounded IMAP IDLE cycle; returns `true` when new `EXISTS` notification arrives.
    pub fn idle_once(&mut self, timeout: Duration) -> Result<bool, String> {
        let tag = self.next_tag();
        self.write_bytes(format!("{tag} IDLE\r\n").as_bytes())?;
        let cont = read_line_quota(&mut self.stream)?;
        if !cont.starts_with(b"+") {
            return Err("IMAP IDLE missing '+' continuation".to_owned());
        }
        self.stream.get_mut().set_timeouts(timeout)?;
        let mut saw_exists = false;
        match read_line_quota(&mut self.stream) {
            Ok(line) => {
                let text = String::from_utf8_lossy(&line).to_ascii_uppercase();
                if text.contains("EXISTS") {
                    saw_exists = true;
                }
            }
            Err(_) => {
                // Bounded timeout during IDLE is expected; exit IDLE cleanly via DONE.
            }
        }
        self.stream
            .get_mut()
            .set_timeouts(Duration::from_secs(15))?;
        self.write_bytes(b"DONE\r\n")?;
        let _ = read_until_tag_quota(&mut self.stream, &tag, false)?;
        Ok(saw_exists)
    }

    pub fn logout(&mut self) {
        let _ = self.send_cmd("LOGOUT");
    }
}

fn wire_mailbox_name(name: &str) -> String {
    // Names returned by IMAP `LIST` are already Modified UTF-7 ASCII (e.g. `&XfJT0ZAB-`);
    // re-encoding them would double-escape `&` into `&-` and break `SELECT` on Chinese folders
    // (163.com, Gmail localized labels, etc.). Only encode when raw non-ASCII Unicode is passed.
    if name.is_ascii() {
        name.to_owned()
    } else {
        encode_modified_utf7(name).unwrap_or_else(|_| name.to_owned())
    }
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\r' | '\n' | '\0') {
            continue;
        }
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn read_line_quota<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("IMAP socket read failed: {e}"))?;
        if avail.is_empty() {
            return Err("unexpected EOF from IMAP server".to_owned());
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            total += pos + 1;
            if total > MAX_LINE_BYTES {
                return Err("IMAP line exceeds MAX_LINE_BYTES".to_owned());
            }
            buf.extend_from_slice(&avail[..pos + 1]);
            reader.consume(pos + 1);
            if buf[..buf.len().saturating_sub(1)].contains(&0) {
                return Err("IMAP line contains forbidden NUL byte".to_owned());
            }
            return Ok(buf);
        }
        total += avail.len();
        if total > MAX_LINE_BYTES {
            return Err("IMAP line exceeds MAX_LINE_BYTES".to_owned());
        }
        buf.extend_from_slice(avail);
        let len = avail.len();
        reader.consume(len);
    }
}

fn read_until_tag_quota<R: BufRead + Read>(
    reader: &mut R,
    expected_tag: &str,
    allow_raw_literal: bool,
) -> Result<ImapResponseBlock, String> {
    let mut wire_buf = Vec::new();
    let tag_prefix = format!("{expected_tag} ");
    let max_frame = if allow_raw_literal {
        MAX_RAW_MESSAGE_BYTES + MAX_METADATA_FRAME_BYTES
    } else {
        MAX_METADATA_FRAME_BYTES
    };

    loop {
        let mut line = read_line_quota(reader)?;
        if wire_buf.len() + line.len() > max_frame {
            return Err("IMAP response frame exceeded budget".to_owned());
        }
        wire_buf.extend_from_slice(&line);

        let trimmed = if line.ends_with(b"\r\n") {
            &line[..line.len() - 2]
        } else {
            &line[..line.len().saturating_sub(1)]
        };

        if let Some(lit_len) = trailing_literal_len(trimmed)? {
            let cap = if allow_raw_literal {
                MAX_RAW_MESSAGE_BYTES
            } else {
                MAX_METADATA_FRAME_BYTES
            };
            if lit_len > cap {
                return Err(format!("IMAP literal length {lit_len} exceeds cap {cap}"));
            }
            if wire_buf.len() + lit_len > max_frame {
                return Err("IMAP response literal exceeded frame budget".to_owned());
            }
            let mut lit = vec![0u8; lit_len];
            reader
                .read_exact(&mut lit)
                .map_err(|e| format!("read IMAP literal failed: {e}"))?;
            wire_buf.extend_from_slice(&lit);
            // Trailing portion after literal on same command line
            let cont_line = read_line_quota(reader)?;
            wire_buf.extend_from_slice(&cont_line);
            continue;
        }

        if line.starts_with(tag_prefix.as_bytes()) {
            break;
        }
        line.clear();
    }
    parse_imap_response_quota(&wire_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_envelope_bodystructure_and_gmail_ids() {
        let sample = concat!(
            "* 12 FETCH (UID 442 X-GM-MSGID 1789001 X-GM-THRID 99001 FLAGS (\\Seen \\Flagged) ",
            "INTERNALDATE \"16-Dec-2026 08:15:00 +0000\" ",
            "ENVELOPE (\"Wed, 16 Dec 2026 08:15:00 +0000\" \"=?UTF-8?B?VGVzdCDkuK3mloc=?=\" ",
            "((\"Alice\" NIL \"alice\" \"example.invalid\")) NIL NIL ",
            "((\"Sec\" NIL \"sec\" \"corp.invalid\")) NIL NIL \"<root@example.invalid>\" \"<msg@example.invalid>\") ",
            "BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 128 3) ",
            "(\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 512 12) ",
            "(\"APPLICATION\" \"PDF\" (\"NAME\" \"report.pdf\") NIL NIL \"BASE64\" 4096 NIL (\"ATTACHMENT\" (\"FILENAME\" \"report.pdf\"))) ",
            "\"MIXED\") ",
            "BODY[HEADER.FIELDS (REFERENCES AUTHENTICATION-RESULTS)] {76}\r\n",
            "References: <r1@example.invalid>\r\nAuthentication-Results: mx.google.com;\r\n\r\n)\r\n",
            "A0005 OK UID FETCH completed\r\n"
        );
        let parsed = parse_imap_response_quota(sample.as_bytes()).expect("parse fetch");
        assert_eq!(parsed.status, Some(ImapStatus::Ok));
        let ImapUntaggedEvent::Fetch(item) = &parsed.untagged[0] else {
            panic!("expected fetch event");
        };
        let meta = decode_fetch_metadata(item).expect("decode meta");
        assert_eq!(meta.uid, 442);
        assert_eq!(meta.gm_msgid, Some(1_789_001));
        assert_eq!(meta.gm_thrid, Some(99_001));
        assert!(meta.seen && meta.flagged);
        assert_eq!(meta.subject, "Test 中文");
        assert_eq!(meta.sender_address, "alice@example.invalid");
        assert!(meta.has_attachments);
        assert!(meta.mime_plan.has_plain && meta.mime_plan.has_html);
        assert_eq!(meta.mime_plan.parts.len(), 3);
        assert_eq!(meta.references_header.as_deref(), Some("<r1@example.invalid>"));
        assert!(!meta.auth_results_headers.is_empty());
    }

    #[test]
    fn rejects_excessive_nesting_and_oversized_literal() {
        let deep = format!("* 1 FETCH ({}a{})\r\nA1 OK\r\n", "(".repeat(40), ")".repeat(40));
        assert!(parse_imap_response_quota(deep.as_bytes()).is_err());

        let huge_lit = b"* 1 FETCH (UID 1 BODY[] {99999999}\r\nabc\r\nA1 OK\r\n";
        assert!(parse_imap_response_quota(huge_lit).is_err());
    }

    #[test]
    fn decodes_rfc2047_q_encoding_starting_with_hex_and_split_utf8() {
        let raw = "=?UTF-8?Q?=E9=9A=90=E7=A7=81=E4=BC=98=E5=85=88_Ru?= =?UTF-8?Q?st_=E9=82=AE=E4=BB=B6?=";
        assert_eq!(decode_rfc2047_words(raw), "隐私优先 Rust 邮件");

        let split_char = "=?UTF-8?Q?=E9=9A?= =?UTF-8?Q?=90?=";
        assert_eq!(decode_rfc2047_words(split_char), "隐");

        assert_eq!(wire_mailbox_name("&XfJT0ZAB-"), "&XfJT0ZAB-");
        assert_eq!(wire_mailbox_name("已发送"), "&XfJT0ZAB-");
    }

    #[test]
    fn parse_tz_offset_rejects_multibyte_utf8_and_out_of_range_without_panic() {
        assert_eq!(parse_tz_offset_secs("+a中"), None);
        assert_eq!(parse_tz_offset_secs("-é00"), None);
        assert_eq!(parse_tz_offset_secs("+9999"), None);
        assert_eq!(parse_tz_offset_secs("+2400"), None);
        assert_eq!(parse_tz_offset_secs("+0860"), None);
        assert_eq!(parse_tz_offset_secs("+0830"), Some(8 * 3600 + 30 * 60));
        assert_eq!(parse_tz_offset_secs("-0500"), Some(-5 * 3600));
        assert_eq!(parse_tz_offset_secs("UTC"), Some(0));
    }
}
