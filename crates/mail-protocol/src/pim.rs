//! Pure-Rust, zero-`unsafe` RFC 5545 iCalendar (`.ics`) and vCard 3.0/4.0 (`.vcf`)
//! parser & exporter with strict size/line/entry quotas and CRLF-injection defense.

use mail_core::domain::{CalendarEventRecord, ContactRecord, RecurrenceKind};
use mail_core::presentation::{
    days_in_month, epoch_ms_to_ymd_hms, ymd_hms_to_epoch_ms,
};

pub const MAX_PIM_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_UNFOLDED_LINE_BYTES: usize = 16 * 1024;
const MAX_PIM_ENTRIES: usize = 2_000;

/// Unfolds RFC 5545 / RFC 6350 folded lines (`CRLF`/`LF` followed by space or tab)
/// with bounded file size and per-line caps.
fn unfold_lines(raw: &[u8]) -> Result<Vec<String>, String> {
    if raw.len() > MAX_PIM_FILE_BYTES {
        return Err(format!(
            "PIM file exceeds {} byte cap",
            MAX_PIM_FILE_BYTES
        ));
    }
    let text = String::from_utf8_lossy(raw);
    let mut lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            if let Some(last) = lines.last_mut() {
                let tail = &line[1..];
                if last.len().saturating_add(tail.len()) > MAX_UNFOLDED_LINE_BYTES {
                    return Err("PIM unfolded line exceeded 16 KiB cap".to_owned());
                }
                last.push_str(tail);
            }
        } else if !line.is_empty() {
            if line.len() > MAX_UNFOLDED_LINE_BYTES {
                return Err("PIM line exceeded 16 KiB cap".to_owned());
            }
            lines.push(line.to_owned());
        }
    }
    Ok(lines)
}

fn unescape_ics_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_ics_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\r' => {}
            '\n' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn sanitize_single_line(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control() && *c != '\r' && *c != '\n')
        .collect()
}

fn split_prop(line: &str) -> Option<(String, Vec<String>, String)> {
    let (lhs, val) = line.split_once(':')?;
    let mut parts = lhs.split(';');
    let name = parts.next()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let params = parts.map(|p| p.trim().to_owned()).collect();
    Some((name, params, val.to_owned()))
}

/// Parses RFC 5545 date / date-time (`YYYYMMDD`, `YYYYMMDDTHHMMSSZ`, `YYYYMMDDTHHMMSS`).
fn parse_ics_datetime(raw: &str, tz_offset_secs: i64) -> Option<(i64, bool)> {
    let s = raw.trim();
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
        let y: i32 = s[0..4].parse().ok()?;
        let m: u32 = s[4..6].parse().ok()?;
        let d: u32 = s[6..8].parse().ok()?;
        if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
            return None;
        }
        return Some((ymd_hms_to_epoch_ms(y, m, d, 0, 0, 0, tz_offset_secs), true));
    }
    let is_utc = s.ends_with('Z') || s.ends_with('z');
    let core = s.trim_end_matches(['Z', 'z']);
    if core.len() >= 15 && core.is_ascii() && core.as_bytes()[8] == b'T' {
        let date = &core[0..8];
        let time = &core[9..15];
        if !date.bytes().all(|b| b.is_ascii_digit()) || !time.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let y: i32 = date[0..4].parse().ok()?;
        let m: u32 = date[4..6].parse().ok()?;
        let d: u32 = date[6..8].parse().ok()?;
        let hh: u32 = time[0..2].parse().ok()?;
        let mm: u32 = time[2..4].parse().ok()?;
        let ss: u32 = time[4..6].parse().ok()?;
        if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) || hh > 23 || mm > 59 || ss > 59 {
            return None;
        }
        let off = if is_utc { 0 } else { tz_offset_secs };
        return Some((ymd_hms_to_epoch_ms(y, m, d, hh, mm, ss, off), false));
    }
    None
}

fn parse_ics_rrule(raw: &str) -> RecurrenceKind {
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("FREQ") {
                return RecurrenceKind::from_db_str(v.trim());
            }
        }
    }
    RecurrenceKind::None
}

fn parse_ics_alarm_minutes(raw: &str) -> Option<u32> {
    // Supports `-PT15M`, `-PT1H`, `-P1D`, `PT0S`.
    let s = raw.trim().trim_start_matches('-').to_ascii_uppercase();
    let body = s.strip_prefix('P')?;
    if let Some(t) = body.strip_prefix('T') {
        if let Some(num) = t.strip_suffix('M') {
            return num.parse::<u32>().ok().map(|v| v.min(43_200));
        }
        if let Some(num) = t.strip_suffix('H') {
            return num.parse::<u32>().ok().map(|v| v.saturating_mul(60).min(43_200));
        }
        if let Some(num) = t.strip_suffix('S') {
            return num.parse::<u32>().ok().map(|v| v / 60);
        }
    } else if let Some(days) = body.strip_suffix('D') {
        return days.parse::<u32>().ok().map(|v| v.saturating_mul(1440).min(43_200));
    }
    None
}

/// Parses RFC 5545 `.ics` bytes into bounded `CalendarEventRecord` values.
pub fn parse_ics_events(
    raw: &[u8],
    tz_offset_secs: i64,
    now_ms: i64,
) -> Result<Vec<CalendarEventRecord>, String> {
    let lines = unfold_lines(raw)?;
    let mut events = Vec::new();
    let mut in_event = false;
    let mut in_alarm = false;
    let mut cur: Option<CalendarEventRecord> = None;

    for line in lines {
        let upper = line.trim().to_ascii_uppercase();
        if upper == "BEGIN:VEVENT" {
            in_event = true;
            in_alarm = false;
            cur = Some(CalendarEventRecord {
                id: format!("ev-{}", uuid::Uuid::new_v4()),
                account_id: None,
                title: String::new(),
                location: String::new(),
                description: String::new(),
                start_epoch_ms: now_ms,
                end_epoch_ms: now_ms.saturating_add(3_600_000),
                all_day: false,
                color_index: 0,
                recurrence: RecurrenceKind::None,
                reminder_minutes: None,
                reminder_fired_at_ms: None,
                source_message_id: None,
                ics_uid: None,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            });
            continue;
        }
        if upper == "END:VEVENT" {
            in_event = false;
            in_alarm = false;
            if let Some(mut ev) = cur.take() {
                if ev.title.trim().is_empty() {
                    ev.title = "(Untitled Event)".to_owned();
                }
                if ev.end_epoch_ms < ev.start_epoch_ms {
                    ev.end_epoch_ms = ev.start_epoch_ms.saturating_add(3_600_000);
                }
                events.push(ev);
                if events.len() >= MAX_PIM_ENTRIES {
                    break;
                }
            }
            continue;
        }
        if !in_event {
            continue;
        }
        if upper == "BEGIN:VALARM" {
            in_alarm = true;
            continue;
        }
        if upper == "END:VALARM" {
            in_alarm = false;
            continue;
        }
        let Some(ev) = cur.as_mut() else {
            continue;
        };
        let Some((name, _params, val)) = split_prop(&line) else {
            continue;
        };
        if in_alarm {
            if name == "TRIGGER" && ev.reminder_minutes.is_none() {
                ev.reminder_minutes = parse_ics_alarm_minutes(&val);
            }
            continue;
        }
        match name.as_str() {
            "UID" => ev.ics_uid = Some(sanitize_single_line(&val)),
            "SUMMARY" => ev.title = unescape_ics_text(&val),
            "LOCATION" => ev.location = unescape_ics_text(&val),
            "DESCRIPTION" => ev.description = unescape_ics_text(&val),
            "DTSTART" => {
                if let Some((ms, is_all_day)) = parse_ics_datetime(&val, tz_offset_secs) {
                    ev.start_epoch_ms = ms;
                    ev.all_day = is_all_day;
                    if is_all_day {
                        ev.end_epoch_ms = ms.saturating_add(86_400_000 - 1);
                    }
                }
            }
            "DTEND" => {
                if let Some((ms, is_all_day)) = parse_ics_datetime(&val, tz_offset_secs) {
                    ev.end_epoch_ms = if is_all_day && ms > ev.start_epoch_ms {
                        ms.saturating_sub(1)
                    } else {
                        ms
                    };
                }
            }
            "RRULE" => ev.recurrence = parse_ics_rrule(&val),
            _ => {}
        }
    }
    Ok(events)
}

fn format_ics_utc(epoch_ms: i64) -> String {
    let (y, m, d, hh, mm, ss) = epoch_ms_to_ymd_hms(epoch_ms);
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Exports `CalendarEventRecord` entries as an RFC 5545 `VCALENDAR 2.0` payload.
pub fn export_events_to_ics(events: &[CalendarEventRecord]) -> String {
    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Tmail//PIM//EN\r\nCALSCALE:GREGORIAN\r\n",
    );
    for ev in events {
        out.push_str("BEGIN:VEVENT\r\n");
        let uid = ev
            .ics_uid
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&ev.id);
        out.push_str(&format!("UID:{}\r\n", sanitize_single_line(uid)));
        out.push_str(&format!("SUMMARY:{}\r\n", escape_ics_text(&ev.title)));
        if !ev.location.trim().is_empty() {
            out.push_str(&format!("LOCATION:{}\r\n", escape_ics_text(&ev.location)));
        }
        if !ev.description.trim().is_empty() {
            out.push_str(&format!("DESCRIPTION:{}\r\n", escape_ics_text(&ev.description)));
        }
        if ev.all_day {
            let (sy, sm, sd, _, _, _) = epoch_ms_to_ymd_hms(ev.start_epoch_ms);
            let (ey, em, ed, _, _, _) = epoch_ms_to_ymd_hms(ev.end_epoch_ms.saturating_add(1));
            out.push_str(&format!("DTSTART;VALUE=DATE:{sy:04}{sm:02}{sd:02}\r\n"));
            out.push_str(&format!("DTEND;VALUE=DATE:{ey:04}{em:02}{ed:02}\r\n"));
        } else {
            out.push_str(&format!("DTSTART:{}\r\n", format_ics_utc(ev.start_epoch_ms)));
            out.push_str(&format!("DTEND:{}\r\n", format_ics_utc(ev.end_epoch_ms)));
        }
        if ev.recurrence != RecurrenceKind::None {
            let freq = match ev.recurrence {
                RecurrenceKind::Daily => "DAILY",
                RecurrenceKind::Weekly => "WEEKLY",
                RecurrenceKind::Monthly => "MONTHLY",
                RecurrenceKind::Yearly => "YEARLY",
                RecurrenceKind::None => unreachable!(),
            };
            out.push_str(&format!("RRULE:FREQ={freq}\r\n"));
        }
        if let Some(mins) = ev.reminder_minutes {
            out.push_str("BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\n");
            out.push_str(&format!("TRIGGER:-PT{mins}M\r\nEND:VALARM\r\n"));
        }
        out.push_str("END:VEVENT\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

fn decode_qp_utf8(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' && i + 2 < bytes.len() {
            let hi = bytes[i + 1];
            let lo = bytes[i + 2];
            if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_vcard_value(params: &[String], val: &str) -> String {
    let is_qp = params.iter().any(|p| {
        let up = p.to_ascii_uppercase();
        up == "QUOTED-PRINTABLE" || up == "ENCODING=QUOTED-PRINTABLE"
    });
    if is_qp {
        unescape_ics_text(&decode_qp_utf8(val))
    } else {
        unescape_ics_text(val)
    }
}

/// Parses vCard 3.0 / 4.0 `.vcf` bytes into bounded `ContactRecord` values
/// (supports UTF-8 Quoted-Printable values common in Outlook / Chinese mail exports).
pub fn parse_vcf_contacts(raw: &[u8], now_ms: i64) -> Result<Vec<ContactRecord>, String> {
    if raw.len() > MAX_PIM_FILE_BYTES {
        return Err(format!("PIM file exceeds {} byte cap", MAX_PIM_FILE_BYTES));
    }
    // Handle soft line breaks (`=\r\n` / `=\n`) used in Quoted-Printable vCards before unfolding.
    let pre = String::from_utf8_lossy(raw)
        .replace("=\r\n", "")
        .replace("=\n", "");
    let lines = unfold_lines(pre.as_bytes())?;
    let mut contacts = Vec::new();
    let mut cur: Option<ContactRecord> = None;

    for line in lines {
        let upper = line.trim().to_ascii_uppercase();
        if upper == "BEGIN:VCARD" {
            cur = Some(ContactRecord {
                id: format!("cnt-{}", uuid::Uuid::new_v4()),
                display_name: String::new(),
                email: String::new(),
                phone: String::new(),
                organization: String::new(),
                group_name: String::new(),
                notes: String::new(),
                local_avatar_path: None,
                starred: false,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            });
            continue;
        }
        if upper == "END:VCARD" {
            if let Some(mut c) = cur.take() {
                if c.display_name.trim().is_empty() && c.email.trim().is_empty() {
                    continue;
                }
                if c.display_name.trim().is_empty() {
                    c.display_name = c.email.clone();
                }
                contacts.push(c);
                if contacts.len() >= MAX_PIM_ENTRIES {
                    break;
                }
            }
            continue;
        }
        let Some(c) = cur.as_mut() else {
            continue;
        };
        let Some((name, params, val)) = split_prop(&line) else {
            continue;
        };
        let base_name = name.rsplit('.').next().unwrap_or(&name);
        match base_name {
            "FN" => c.display_name = decode_vcard_value(&params, &val),
            "N" if c.display_name.is_empty() => {
                let decoded = decode_vcard_value(&params, &val);
                let parts: Vec<&str> = decoded.split(';').map(str::trim).collect();
                let family = parts.first().copied().unwrap_or("");
                let given = parts.get(1).copied().unwrap_or("");
                let joined = format!("{given} {family}").trim().to_owned();
                if !joined.is_empty() {
                    c.display_name = joined;
                }
            }
            "EMAIL" if c.email.is_empty() => c.email = sanitize_single_line(&val).trim().to_owned(),
            "TEL" if c.phone.is_empty() => c.phone = sanitize_single_line(&val).trim().to_owned(),
            "ORG" if c.organization.is_empty() => {
                let decoded = decode_vcard_value(&params, &val);
                c.organization = decoded.split(';').next().unwrap_or("").trim().to_owned();
            }
            "CATEGORIES" if c.group_name.is_empty() => {
                let decoded = decode_vcard_value(&params, &val);
                c.group_name = decoded.split(',').next().unwrap_or("").trim().to_owned();
            }
            "NOTE" if c.notes.is_empty() => c.notes = decode_vcard_value(&params, &val),
            _ => {}
        }
    }
    Ok(contacts)
}

/// Exports `ContactRecord` entries as a vCard 3.0 `.vcf` file with injection-safe escaping.
pub fn export_contacts_to_vcf(contacts: &[ContactRecord]) -> String {
    let mut out = String::new();
    for c in contacts {
        out.push_str("BEGIN:VCARD\r\nVERSION:3.0\r\n");
        out.push_str(&format!("FN:{}\r\n", escape_ics_text(&c.display_name)));
        out.push_str(&format!("N:{};;;;\r\n", escape_ics_text(&c.display_name)));
        if !c.email.trim().is_empty() {
            out.push_str(&format!("EMAIL:{}\r\n", sanitize_single_line(&c.email)));
        }
        if !c.phone.trim().is_empty() {
            out.push_str(&format!("TEL:{}\r\n", sanitize_single_line(&c.phone)));
        }
        if !c.organization.trim().is_empty() {
            out.push_str(&format!("ORG:{}\r\n", escape_ics_text(&c.organization)));
        }
        if !c.group_name.trim().is_empty() {
            out.push_str(&format!("CATEGORIES:{}\r\n", escape_ics_text(&c.group_name)));
        }
        if !c.notes.trim().is_empty() {
            out.push_str(&format!("NOTE:{}\r\n", escape_ics_text(&c.notes)));
        }
        out.push_str("END:VCARD\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ics_roundtrip_handles_folding_allday_recurrence_and_alarm() {
        let sample = concat!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:mtg-101\r\n",
            "SUMMARY:Product Sync\\, Q4\r\n",
            "LOCATION:Room 302\r\n",
            "DESCRIPTION:Line 1\\nLine 2\r\n",
            " continued\r\n",
            "DTSTART:20261221T090000Z\r\n",
            "DTEND:20261221T100000Z\r\n",
            "RRULE:FREQ=WEEKLY\r\n",
            "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
            "END:VEVENT\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:holiday-1\r\n",
            "SUMMARY:Holiday\r\n",
            "DTSTART;VALUE=DATE:20261225\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n",
        );
        let events = parse_ics_events(sample.as_bytes(), 0, 1000).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].ics_uid.as_deref(), Some("mtg-101"));
        assert_eq!(events[0].title, "Product Sync, Q4");
        assert_eq!(events[0].description, "Line 1\nLine 2continued");
        assert_eq!(events[0].recurrence, RecurrenceKind::Weekly);
        assert_eq!(events[0].reminder_minutes, Some(15));
        assert!(events[1].all_day);

        let exported = export_events_to_ics(&events);
        let reparsed = parse_ics_events(exported.as_bytes(), 0, 1000).unwrap();
        assert_eq!(reparsed.len(), 2);
        assert_eq!(reparsed[0].title, "Product Sync, Q4");
        assert_eq!(reparsed[0].recurrence, RecurrenceKind::Weekly);
        assert_eq!(reparsed[0].reminder_minutes, Some(15));
        assert!(reparsed[1].all_day);
    }

    #[test]
    fn vcf_roundtrip_decodes_utf8_quoted_printable_chinese() {
        let sample = concat!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\n",
            "FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:=E5=BC=A0=E4=B8=89\r\n",
            "EMAIL:zhangsan@example.cn\r\n",
            "TEL:+86-13800000000\r\n",
            "ORG:Acme\\, Inc.\r\n",
            "CATEGORIES:Work,Core\r\n",
            "NOTE:Note line 1\\nline 2\r\n",
            "END:VCARD\r\n",
        );
        let contacts = parse_vcf_contacts(sample.as_bytes(), 100).unwrap();
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].display_name, "张三");
        assert_eq!(contacts[0].email, "zhangsan@example.cn");
        assert_eq!(contacts[0].organization, "Acme, Inc.");
        assert_eq!(contacts[0].group_name, "Work");

        let exported = export_contacts_to_vcf(&contacts);
        assert!(!exported.contains("\r\n\r\n"));
        let reparsed = parse_vcf_contacts(exported.as_bytes(), 100).unwrap();
        assert_eq!(reparsed[0].display_name, "张三");
        assert_eq!(reparsed[0].email, "zhangsan@example.cn");
    }

    #[test]
    fn pim_parsers_enforce_line_cap_and_reject_oversized_files() {
        let huge = vec![b'A'; MAX_PIM_FILE_BYTES + 16];
        assert!(parse_ics_events(&huge, 0, 0).is_err());
        assert!(parse_vcf_contacts(&huge, 0).is_err());
        let long_line = format!("SUMMARY:{}\r\n", "x".repeat(MAX_UNFOLDED_LINE_BYTES + 32));
        assert!(parse_ics_events(long_line.as_bytes(), 0, 0).is_err());
        let empty = parse_ics_events(b"garbage\r\n", 0, 0).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn parse_ics_datetime_rejects_non_ascii_without_panicking() {
        for bad in [
            "12345678T12中中",
            "1234中678T123456",
            "20261223T中中中中",
            "202612中中",
            "20261223T120000中",
        ] {
            assert_eq!(parse_ics_datetime(bad, 0), None, "expected None for {bad:?}");
        }
        let malicious = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:bad\r\nSUMMARY:x\r\nDTSTART:12345678T12中中\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let events = parse_ics_events(malicious.as_bytes(), 0, 1234).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].start_epoch_ms, 1234);
    }

    #[test]
    fn parse_vcf_contacts_rejects_oversized_soft_wrapped_payload_before_copy() {
        let mut payload = String::from("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Big\r\nNOTE:");
        // Pad past 4 MiB using QP soft line breaks so naive pre-replacement would shrink under cap.
        while payload.len() <= MAX_PIM_FILE_BYTES + 1024 {
            payload.push_str("=\r\n");
        }
        payload.push_str("\r\nEND:VCARD\r\n");
        assert!(payload.len() > MAX_PIM_FILE_BYTES);
        assert!(parse_vcf_contacts(payload.as_bytes(), 0).is_err());
    }
}
