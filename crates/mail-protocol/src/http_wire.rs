//! Unified zero-dependency, zero-`unsafe` bounded HTTP/1.1 response reader
//! and strict chunked transfer decoder shared across DoH, OAuth2, JMAP, Updater,
//! and Privacy Proxy.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CHUNK_FRAMING_OVERHEAD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct HttpReadLimits {
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    pub total_timeout: Duration,
    /// Allow `std::io::ErrorKind::UnexpectedEof` (peers omitting TLS `close_notify`,
    /// e.g. Tencent DNSPod DoH) ONLY after framing verifies a complete body (or on
    /// valid close-delimited responses).
    pub allow_close_notify_eof: bool,
}

impl HttpReadLimits {
    pub fn new(max_body_bytes: usize, total_timeout: Duration) -> Self {
        Self {
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes,
            total_timeout,
            allow_close_notify_eof: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub raw_bytes_read: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedHttpHeader {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_bytes_written: u64,
}

impl StreamedHttpHeader {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl ParsedHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkedOutcome {
    Complete(Vec<u8>),
    Incomplete,
}

/// Strictly decodes an HTTP/1.1 `Transfer-Encoding: chunked` payload.
/// Uses checked arithmetic on every size addition and requires an explicit
/// `0\r\n...\r\n` terminating chunk before returning `ChunkedOutcome::Complete`.
pub fn decode_chunked_strict(data: &[u8], max_body_bytes: usize) -> Result<ChunkedOutcome, String> {
    if data.is_empty() {
        return Ok(ChunkedOutcome::Incomplete);
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        if pos >= data.len() {
            return Ok(ChunkedOutcome::Incomplete);
        }
        let Some(end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(ChunkedOutcome::Incomplete);
        };
        let line_end = pos
            .checked_add(end)
            .ok_or_else(|| "chunked header offset overflow".to_owned())?;
        let data_start = line_end
            .checked_add(2)
            .ok_or_else(|| "chunked header offset overflow".to_owned())?;
        let line = std::str::from_utf8(&data[pos..line_end])
            .map_err(|_| "non-UTF8 chunk size line".to_owned())?;
        let sz_hex = line
            .split(';')
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| c == ' ' || c == '\t');
        if sz_hex.is_empty() || !sz_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid chunked size hex token".to_owned());
        }
        let sz = usize::from_str_radix(sz_hex, 16)
            .map_err(|_| "chunked size overflows usize".to_owned())?;
        if sz == 0 {
            let tail = &data[data_start..];
            if tail.starts_with(b"\r\n") {
                return Ok(ChunkedOutcome::Complete(out));
            }
            if tail.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(ChunkedOutcome::Complete(out));
            }
            return Ok(ChunkedOutcome::Incomplete);
        }
        let new_len = out
            .len()
            .checked_add(sz)
            .ok_or_else(|| "chunked body length overflow".to_owned())?;
        if new_len > max_body_bytes {
            return Err(format!(
                "chunked HTTP body exceeds {} byte limit",
                max_body_bytes
            ));
        }
        let chunk_end = data_start
            .checked_add(sz)
            .ok_or_else(|| "chunked payload offset overflow".to_owned())?;
        let next_pos = chunk_end
            .checked_add(2)
            .ok_or_else(|| "chunked trailing CRLF offset overflow".to_owned())?;
        if next_pos > data.len() {
            return Ok(ChunkedOutcome::Incomplete);
        }
        if &data[chunk_end..next_pos] != b"\r\n" {
            return Err("missing CRLF terminator after chunk payload".to_owned());
        }
        out.extend_from_slice(&data[data_start..chunk_end]);
        pos = next_pos;
    }
}

struct ParsedHeaderMeta {
    body_start: usize,
    status: u16,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
}

fn parse_headers_and_framing(
    hdr_bytes: &[u8],
    max_body_bytes: usize,
) -> Result<ParsedHeaderMeta, String> {
    let hdr_str = std::str::from_utf8(hdr_bytes)
        .map_err(|_| "non-UTF8 HTTP response headers".to_owned())?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&c| (100..=599).contains(&c))
        .ok_or_else(|| format!("invalid HTTP status line `{status_line}`"))?;

    let mut headers = Vec::new();
    let mut has_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| "malformed HTTP header line without colon".to_owned())?;
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("transfer-encoding") {
            for tok in val.split(',') {
                let norm = tok.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    continue;
                }
                if norm == "chunked" {
                    has_chunked = true;
                } else if norm != "identity" {
                    return Err(format!("unsupported Transfer-Encoding `{norm}`"));
                }
            }
        } else if key.eq_ignore_ascii_case("content-length") {
            for part in val.split(',') {
                let p = part.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid Content-Length header `{val}`"));
                }
                let parsed = p
                    .parse::<usize>()
                    .map_err(|_| "Content-Length overflows usize".to_owned())?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err("conflicting duplicate Content-Length headers".to_owned());
                    }
                } else {
                    content_length = Some(parsed);
                }
            }
        }
        headers.push((key.to_ascii_lowercase(), val.to_owned()));
    }

    if has_chunked && content_length.is_some() {
        return Err(
            "ambiguous HTTP framing: both Transfer-Encoding: chunked and Content-Length present"
                .to_owned(),
        );
    }

    let framing = if has_chunked {
        BodyFraming::Chunked
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(format!(
                "HTTP Content-Length {len} exceeds {max_body_bytes} byte limit"
            ));
        }
        BodyFraming::ContentLength(len)
    } else if matches!(status, 204 | 304) || (100..200).contains(&status) {
        BodyFraming::ContentLength(0)
    } else {
        BodyFraming::CloseDelimited
    };

    Ok(ParsedHeaderMeta {
        body_start: hdr_bytes.len() + 4,
        status,
        headers,
        framing,
    })
}

/// Reads and strictly frames a complete HTTP/1.1 response from `reader`
/// honoring independent header limit, body limit, and overall wall-clock deadline.
pub fn read_http_response<R: Read + ?Sized>(
    reader: &mut R,
    limits: &HttpReadLimits,
) -> Result<ParsedHttpResponse, String> {
    let started = Instant::now();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut parsed_meta: Option<ParsedHeaderMeta> = None;

    loop {
        if started.elapsed() >= limits.total_timeout {
            return Err("HTTP response exceeded total read timeout".to_owned());
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if parsed_meta.is_none() {
                    if let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        if sep > limits.max_header_bytes {
                            return Err("HTTP response headers exceeded size limit".to_owned());
                        }
                        parsed_meta = Some(parse_headers_and_framing(
                            &raw[..sep],
                            limits.max_body_bytes,
                        )?);
                    } else if raw.len() > limits.max_header_bytes {
                        return Err("HTTP response headers exceeded size limit".to_owned());
                    }
                }
                if let Some(meta) = parsed_meta.as_ref() {
                    let body_len = raw.len().saturating_sub(meta.body_start);
                    match meta.framing {
                        BodyFraming::ContentLength(expected) => {
                            if body_len >= expected {
                                let body = raw[meta.body_start..meta.body_start + expected].to_vec();
                                return Ok(ParsedHttpResponse {
                                    status: meta.status,
                                    headers: meta.headers.clone(),
                                    body,
                                    raw_bytes_read: raw.len(),
                                });
                            }
                            if raw.len()
                                > meta
                                    .body_start
                                    .saturating_add(limits.max_body_bytes)
                                    .saturating_add(MAX_CHUNK_FRAMING_OVERHEAD)
                            {
                                return Err("HTTP response exceeded size cap".to_owned());
                            }
                        }
                        BodyFraming::Chunked => {
                            if body_len
                                > limits
                                    .max_body_bytes
                                    .saturating_add(MAX_CHUNK_FRAMING_OVERHEAD)
                            {
                                return Err("chunked HTTP response exceeded size cap".to_owned());
                            }
                            if let ChunkedOutcome::Complete(body) =
                                decode_chunked_strict(&raw[meta.body_start..], limits.max_body_bytes)?
                            {
                                return Ok(ParsedHttpResponse {
                                    status: meta.status,
                                    headers: meta.headers.clone(),
                                    body,
                                    raw_bytes_read: raw.len(),
                                });
                            }
                        }
                        BodyFraming::CloseDelimited => {
                            if body_len > limits.max_body_bytes {
                                return Err("HTTP response body exceeded size limit".to_owned());
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if limits.allow_close_notify_eof && parsed_meta.is_some() {
                    break;
                }
                return Err(format!("read HTTP response failed: {e}"));
            }
            Err(e) => return Err(format!("read HTTP response failed: {e}")),
        }
    }

    let meta = parsed_meta.ok_or_else(|| "missing HTTP header terminator".to_owned())?;
    let body_slice = &raw[meta.body_start..];
    let body = match meta.framing {
        BodyFraming::ContentLength(expected) => {
            if body_slice.len() < expected {
                return Err(format!(
                    "truncated HTTP body (got {} of {expected} bytes)",
                    body_slice.len()
                ));
            }
            body_slice[..expected].to_vec()
        }
        BodyFraming::Chunked => match decode_chunked_strict(body_slice, limits.max_body_bytes)? {
            ChunkedOutcome::Complete(b) => b,
            ChunkedOutcome::Incomplete => {
                return Err("truncated chunked HTTP body (missing 0\\r\\n terminator)".to_owned());
            }
        },
        BodyFraming::CloseDelimited => {
            if body_slice.len() > limits.max_body_bytes {
                return Err("HTTP response body exceeded size limit".to_owned());
            }
            body_slice.to_vec()
        }
    };
    Ok(ParsedHttpResponse {
        status: meta.status,
        headers: meta.headers,
        body,
        raw_bytes_read: raw.len(),
    })
}

/// Streams a strict HTTP/1.1 response body directly to the writer returned by `make_writer`.
/// Returning `Ok(None)` from `make_writer` skips reading the body and returns headers immediately
/// (useful for `3xx` redirects or non-200 error responses).
pub fn stream_http_response_with_sink<R: Read, F, W>(
    reader: &mut R,
    limits: &HttpReadLimits,
    make_writer: F,
) -> Result<StreamedHttpHeader, String>
where
    F: FnOnce(u16, &[(String, String)]) -> Result<Option<W>, String>,
    W: Write,
{
    let started = Instant::now();
    let mut raw = Vec::new();
    let mut buf = [0u8; 64 * 1024];

    // Phase 1: read until end of HTTP headers (`\r\n\r\n`).
    let meta = loop {
        if let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            if sep > limits.max_header_bytes {
                return Err("HTTP response headers exceeded size limit".to_owned());
            }
            break parse_headers_and_framing(&raw[..sep], limits.max_body_bytes)?;
        }
        if raw.len() > limits.max_header_bytes {
            return Err("HTTP response headers exceeded size limit".to_owned());
        }
        if started.elapsed() >= limits.total_timeout {
            return Err("HTTP response exceeded total read timeout".to_owned());
        }
        match reader.read(&mut buf[..8192]) {
            Ok(0) => return Err("missing HTTP header terminator".to_owned()),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read HTTP response headers failed: {e}")),
        }
    };

    let Some(mut writer) = make_writer(meta.status, &meta.headers)? else {
        return Ok(StreamedHttpHeader {
            status: meta.status,
            headers: meta.headers,
            body_bytes_written: 0,
        });
    };

    let initial_body = &raw[meta.body_start..];
    let mut written: u64 = 0;

    match meta.framing {
        BodyFraming::ContentLength(expected) => {
            let take_init = initial_body.len().min(expected);
            if take_init > 0 {
                writer
                    .write_all(&initial_body[..take_init])
                    .map_err(|e| format!("write streamed HTTP body failed: {e}"))?;
                written += take_init as u64;
            }
            let expected_u64 = expected as u64;
            while written < expected_u64 {
                if started.elapsed() >= limits.total_timeout {
                    return Err("HTTP response exceeded total read timeout".to_owned());
                }
                let rem = (expected_u64 - written).min(buf.len() as u64) as usize;
                match reader.read(&mut buf[..rem]) {
                    Ok(0) => {
                        return Err(format!(
                            "truncated HTTP body (got {written} of {expected_u64} bytes)"
                        ));
                    }
                    Ok(n) => {
                        writer
                            .write_all(&buf[..n])
                            .map_err(|e| format!("write streamed HTTP body failed: {e}"))?;
                        written += n as u64;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        if limits.allow_close_notify_eof && written >= expected_u64 {
                            break;
                        }
                        return Err(format!("read streamed HTTP body failed: {e}"));
                    }
                    Err(e) => return Err(format!("read streamed HTTP body failed: {e}")),
                }
            }
        }
        BodyFraming::Chunked => {
            let mut pending = initial_body.to_vec();
            let mut max_rem = limits.max_body_bytes;
            loop {
                match read_one_stream_chunk(reader, &mut pending, &mut buf, started, limits)? {
                    Some(sz) => {
                        if sz > max_rem {
                            return Err(format!(
                                "chunked HTTP body exceeds {} byte limit",
                                limits.max_body_bytes
                            ));
                        }
                        max_rem -= sz;
                        stream_exact_bytes(
                            reader,
                            &mut pending,
                            &mut buf,
                            sz,
                            &mut writer,
                            started,
                            limits,
                        )?;
                        written += sz as u64;
                        // Consume mandatory CRLF after chunk payload.
                        let mut crlf = [0u8; 2];
                        fill_exact_from_pending(
                            reader,
                            &mut pending,
                            &mut buf,
                            &mut crlf,
                            started,
                            limits,
                        )?;
                        if &crlf != b"\r\n" {
                            return Err("missing CRLF terminator after HTTP chunk".to_owned());
                        }
                    }
                    None => {
                        // Consume trailer section ending in empty CRLF line.
                        loop {
                            let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") else {
                                if pending.len() > limits.max_header_bytes {
                                    return Err("HTTP chunk trailers exceeded limit".to_owned());
                                }
                                if started.elapsed() >= limits.total_timeout {
                                    return Err("HTTP response exceeded total read timeout".to_owned());
                                }
                                match reader.read(&mut buf[..4096]) {
                                    Ok(0) => {
                                        if limits.allow_close_notify_eof && pending.is_empty() {
                                            break;
                                        }
                                        return Err("truncated chunked HTTP trailer".to_owned());
                                    }
                                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::UnexpectedEof
                                            && limits.allow_close_notify_eof
                                            && pending.is_empty() =>
                                    {
                                        break;
                                    }
                                    Err(e) => return Err(format!("read HTTP chunk trailer failed: {e}")),
                                }
                                continue;
                            };
                            if pos == 0 {
                                break;
                            }
                            pending.drain(..pos + 2);
                        }
                        break;
                    }
                }
            }
        }
        BodyFraming::CloseDelimited => {
            if initial_body.len() > limits.max_body_bytes {
                return Err("HTTP response body exceeded size limit".to_owned());
            }
            if !initial_body.is_empty() {
                writer
                    .write_all(initial_body)
                    .map_err(|e| format!("write streamed HTTP body failed: {e}"))?;
                written += initial_body.len() as u64;
            }
            loop {
                if started.elapsed() >= limits.total_timeout {
                    return Err("HTTP response exceeded total read timeout".to_owned());
                }
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let next = written
                            .checked_add(n as u64)
                            .ok_or_else(|| "HTTP body length overflow".to_owned())?;
                        if next > limits.max_body_bytes as u64 {
                            return Err("HTTP response body exceeded size limit".to_owned());
                        }
                        writer
                            .write_all(&buf[..n])
                            .map_err(|e| format!("write streamed HTTP body failed: {e}"))?;
                        written = next;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        if limits.allow_close_notify_eof {
                            break;
                        }
                        return Err(format!("read streamed HTTP body failed: {e}"));
                    }
                    Err(e) => return Err(format!("read streamed HTTP body failed: {e}")),
                }
            }
        }
    }

    writer
        .flush()
        .map_err(|e| format!("flush streamed HTTP body failed: {e}"))?;
    Ok(StreamedHttpHeader {
        status: meta.status,
        headers: meta.headers,
        body_bytes_written: written,
    })
}

fn read_one_stream_chunk<R: Read>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    buf: &mut [u8],
    started: Instant,
    limits: &HttpReadLimits,
) -> Result<Option<usize>, String> {
    loop {
        if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
            let line = std::str::from_utf8(&pending[..pos])
                .map_err(|_| "non-UTF8 chunk size line".to_owned())?;
            let sz_hex = line
                .split(';')
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| c == ' ' || c == '\t');
            if sz_hex.is_empty() || !sz_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid chunked size hex token".to_owned());
            }
            let sz = usize::from_str_radix(sz_hex, 16)
                .map_err(|_| "chunked size overflows usize".to_owned())?;
            pending.drain(..pos + 2);
            return Ok((sz != 0).then_some(sz));
        }
        if pending.len() > MAX_CHUNK_FRAMING_OVERHEAD {
            return Err("chunk size line exceeded limit".to_owned());
        }
        if started.elapsed() >= limits.total_timeout {
            return Err("HTTP response exceeded total read timeout".to_owned());
        }
        match reader.read(&mut buf[..4096]) {
            Ok(0) => return Err("truncated chunked HTTP body (missing 0\\r\\n terminator)".to_owned()),
            Ok(n) => pending.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read HTTP chunk header failed: {e}")),
        }
    }
}

fn stream_exact_bytes<R: Read, W: Write>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    buf: &mut [u8],
    mut remaining: usize,
    writer: &mut W,
    started: Instant,
    limits: &HttpReadLimits,
) -> Result<(), String> {
    if !pending.is_empty() {
        let take = pending.len().min(remaining);
        writer
            .write_all(&pending[..take])
            .map_err(|e| format!("write streamed HTTP chunk failed: {e}"))?;
        pending.drain(..take);
        remaining -= take;
    }
    while remaining > 0 {
        if started.elapsed() >= limits.total_timeout {
            return Err("HTTP response exceeded total read timeout".to_owned());
        }
        let want = remaining.min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => return Err("truncated chunked HTTP payload".to_owned()),
            Ok(n) => {
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("write streamed HTTP chunk failed: {e}"))?;
                remaining -= n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read HTTP chunk payload failed: {e}")),
        }
    }
    Ok(())
}

fn fill_exact_from_pending<R: Read>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    buf: &mut [u8],
    out: &mut [u8],
    started: Instant,
    limits: &HttpReadLimits,
) -> Result<(), String> {
    let mut filled = 0usize;
    if !pending.is_empty() {
        let take = pending.len().min(out.len());
        out[..take].copy_from_slice(&pending[..take]);
        pending.drain(..take);
        filled += take;
    }
    while filled < out.len() {
        if started.elapsed() >= limits.total_timeout {
            return Err("HTTP response exceeded total read timeout".to_owned());
        }
        let want = (out.len() - filled).min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => return Err("truncated HTTP chunk terminator".to_owned()),
            Ok(n) => {
                out[filled..filled + n].copy_from_slice(&buf[..n]);
                filled += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read HTTP chunk terminator failed: {e}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    struct SplitReader {
        parts: Vec<Vec<u8>>,
        idx: usize,
        eof_err: bool,
    }

    impl Read for SplitReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.idx >= self.parts.len() {
                if self.eof_err {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "missing close_notify",
                    ));
                }
                return Ok(0);
            }
            let part = &self.parts[self.idx];
            let n = part.len().min(buf.len());
            buf[..n].copy_from_slice(&part[..n]);
            if n == part.len() {
                self.idx += 1;
            } else {
                self.parts[self.idx].drain(..n);
            }
            Ok(n)
        }
    }

    #[test]
    fn rejects_chunked_integer_overflow_and_missing_terminator() {
        assert!(decode_chunked_strict(b"FFFFFFFFFFFFFFFF\r\nabc\r\n", 1024).is_err());
        assert!(decode_chunked_strict(b"FFFFFFFFFFFFFFFE\r\n", 1024).is_err());
        assert_eq!(
            decode_chunked_strict(b"", 1024).unwrap(),
            ChunkedOutcome::Incomplete
        );
        assert_eq!(
            decode_chunked_strict(b"3\r\nabc\r\n", 1024).unwrap(),
            ChunkedOutcome::Incomplete
        );
        assert_eq!(
            decode_chunked_strict(b"3\r\nabc\r\n0\r\n\r\n", 1024).unwrap(),
            ChunkedOutcome::Complete(b"abc".to_vec())
        );
    }

    #[test]
    fn handles_split_chunked_packets_and_doh_missing_close_notify() {
        let mut split = SplitReader {
            parts: vec![
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding:  Chunked\r\n\r\n".to_vec(),
                b"5\r\nhello\r\n".to_vec(),
                b"0\r\n\r\n".to_vec(),
            ],
            idx: 0,
            eof_err: true,
        };
        let resp = read_http_response(&mut split, &HttpReadLimits::new(1024, Duration::from_secs(2)))
            .expect("split chunked should complete without truncation");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello");

        let mut cl_eof = SplitReader {
            parts: vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec(),
                b"pong".to_vec(),
            ],
            idx: 0,
            eof_err: true,
        };
        let resp2 = read_http_response(&mut cl_eof, &HttpReadLimits::new(1024, Duration::from_secs(2)))
            .expect("complete CL body tolerates missing close_notify");
        assert_eq!(resp2.body, b"pong");

        let mut trunc_eof = SplitReader {
            parts: vec![b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".to_vec()],
            idx: 0,
            eof_err: true,
        };
        assert!(
            read_http_response(&mut trunc_eof, &HttpReadLimits::new(1024, Duration::from_secs(2)))
                .is_err()
        );
    }

    #[test]
    fn rejects_ambiguous_cl_plus_chunked_and_oversized_headers() {
        let mut both = Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        );
        assert!(
            read_http_response(&mut both, &HttpReadLimits::new(1024, Duration::from_secs(2)))
                .is_err()
        );

        let big_hdr = format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n", "a".repeat(20_000));
        let mut r = Cursor::new(big_hdr.into_bytes());
        assert!(read_http_response(&mut r, &HttpReadLimits::new(1024, Duration::from_secs(2))).is_err());
    }
}
