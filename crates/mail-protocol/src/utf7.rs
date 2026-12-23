//! RFC 3501 Section 5.1.3 Modified UTF-7 mailbox name encoder/decoder
//! with strict length bounds and malformed sequence rejection.

const MAX_MAILBOX_NAME_BYTES: usize = 4096;

/// Encodes a Unicode IMAP mailbox name into Modified UTF-7 (`&...-` with `,` replacing `/`).
pub fn encode_modified_utf7(input: &str) -> Result<String, String> {
    if input.len() > MAX_MAILBOX_NAME_BYTES {
        return Err("mailbox name exceeds 4096 bytes".to_owned());
    }
    let mut out = String::with_capacity(input.len());
    let mut non_ascii: Vec<u16> = Vec::new();

    let flush_utf16 = |buf: &mut Vec<u16>, out: &mut String| {
        if buf.is_empty() {
            return;
        }
        let mut raw = Vec::with_capacity(buf.len() * 2);
        for unit in buf.drain(..) {
            raw.extend_from_slice(&unit.to_be_bytes());
        }
        out.push('&');
        out.push_str(&encode_mod_b64(&raw));
        out.push('-');
    };

    for ch in input.chars() {
        let cp = ch as u32;
        if (0x20..=0x7E).contains(&cp) {
            flush_utf16(&mut non_ascii, &mut out);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut units = [0u16; 2];
            non_ascii.extend_from_slice(ch.encode_utf16(&mut units));
        }
    }
    flush_utf16(&mut non_ascii, &mut out);
    Ok(out)
}

/// Decodes an IMAP Modified UTF-7 mailbox name into UTF-8 cleanly without panicking.
pub fn decode_modified_utf7(input: &str) -> Result<String, String> {
    if input.len() > MAX_MAILBOX_NAME_BYTES {
        return Err("encoded mailbox name exceeds 4096 bytes".to_owned());
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b != b'&' {
            if !b.is_ascii() || b < 0x20 || b == 0x7F {
                return Err("invalid non-printable byte in modified UTF-7".to_owned());
            }
            out.push(b as char);
            i += 1;
            continue;
        }
        // Start of '&' shift sequence
        i += 1;
        if i >= bytes.len() {
            return Err("unterminated '&' escape in modified UTF-7".to_owned());
        }
        if bytes[i] == b'-' {
            out.push('&');
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'-' {
            i += 1;
        }
        if i >= bytes.len() {
            return Err("unterminated modified UTF-7 base64 sequence".to_owned());
        }
        let raw_b64 = &bytes[start..i];
        i += 1; // skip '-'

        let utf16_bytes = decode_mod_b64(raw_b64)?;
        if utf16_bytes.len() % 2 != 0 {
            return Err("odd UTF-16 byte count in modified UTF-7".to_owned());
        }
        let units: Vec<u16> = utf16_bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        for res in char::decode_utf16(units) {
            let ch = res.map_err(|_| "invalid UTF-16 surrogate in modified UTF-7".to_owned())?;
            out.push(ch);
        }
    }

    Ok(out)
}

fn encode_mod_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3F] as char);
        }
    }
    out
}

fn mod_b64_val(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b',' => Ok(63),
        _ => Err(format!("invalid modified UTF-7 base64 char 0x{b:02x}")),
    }
}

fn decode_mod_b64(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.is_empty() || input.len() % 4 == 1 {
        return Err("invalid modified UTF-7 base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut i = 0usize;
    while i < input.len() {
        let rem = input.len() - i;
        let v0 = mod_b64_val(input[i])?;
        let v1 = mod_b64_val(input[i + 1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if rem >= 3 {
            let v2 = mod_b64_val(input[i + 2])?;
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            if rem >= 4 {
                let v3 = mod_b64_val(input[i + 3])?;
                out.push(((v2 & 0x03) << 6) | v3);
                i += 4;
                continue;
            }
            i += 3;
            continue;
        }
        i += 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modified_utf7_roundtrips_cjk_ampersand_and_emoji() {
        let samples = [
            "INBOX",
            "已发送",
            "R&D/财务报表",
            "[Gmail]/All Mail",
            "Security 🔒 告警",
        ];
        for sample in samples {
            let encoded = encode_modified_utf7(sample).expect("encode");
            let decoded = decode_modified_utf7(&encoded).expect("decode");
            assert_eq!(decoded, sample);
        }
        assert_eq!(encode_modified_utf7("已发送").unwrap(), "&XfJT0ZAB-");
        assert_eq!(decode_modified_utf7("&XfJT0ZAB-").unwrap(), "已发送");
        assert_eq!(decode_modified_utf7("A&-B").unwrap(), "A&B");
    }

    #[test]
    fn modified_utf7_rejects_malformed_inputs_without_panicking() {
        for bad in ["&", "&abc", "&/", "&==", "&-unclosed&", "\x00bad"] {
            assert!(decode_modified_utf7(bad).is_err(), "expected err for {bad:?}");
        }
    }
}
