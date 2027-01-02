//! Quota-hardened SMTP Submission (RFC 6409 / RFC 5321) wire codec & strict-TLS client.

use crate::tls::{StrictTlsConnector, StrictTlsStream, connect_tcp_with_timeout};
use base64::Engine as _;
use mail_core::domain::TlsMode;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;
use zeroize::Zeroizing;

pub const MAX_SMTP_LINE_BYTES: usize = 8192;
pub const MAX_SMTP_REPLY_LINES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpReply {
    pub code: u16,
    pub lines: Vec<String>,
}

/// Pure Sans-IO quota-bound SMTP multiline reply parser (for Fuzz & protocol safety).
pub fn parse_smtp_response_quota(input: &[u8]) -> Result<SmtpReply, String> {
    let mut code: Option<u16> = None;
    let mut lines = Vec::new();
    let mut offset = 0usize;

    while offset < input.len() {
        if lines.len() >= MAX_SMTP_REPLY_LINES {
            return Err("SMTP reply exceeds MAX_SMTP_REPLY_LINES (64)".to_owned());
        }
        let Some(rel_nl) = input[offset..].iter().position(|&b| b == b'\n') else {
            return Err("incomplete SMTP reply line".to_owned());
        };
        if rel_nl > MAX_SMTP_LINE_BYTES {
            return Err("SMTP line exceeds MAX_SMTP_LINE_BYTES (8192)".to_owned());
        }
        let mut raw_line = &input[offset..offset + rel_nl];
        if raw_line.ends_with(b"\r") {
            raw_line = &raw_line[..raw_line.len() - 1];
        }
        if raw_line.contains(&0) {
            return Err("SMTP reply contains forbidden NUL byte".to_owned());
        }
        offset += rel_nl + 1;

        if raw_line.len() < 3 || !raw_line[..3].iter().all(u8::is_ascii_digit) {
            return Err("malformed SMTP status code".to_owned());
        }
        let line_code: u16 = std::str::from_utf8(&raw_line[..3])
            .map_err(|_| "non-UTF8 SMTP code".to_owned())?
            .parse()
            .map_err(|_| "invalid SMTP code".to_owned())?;
        if let Some(prev) = code {
            if prev != line_code {
                return Err("inconsistent multiline SMTP reply code".to_owned());
            }
        } else {
            code = Some(line_code);
        }

        let sep = raw_line.get(3).copied().unwrap_or(b' ');
        let text = if raw_line.len() > 4 {
            String::from_utf8_lossy(&raw_line[4..]).into_owned()
        } else {
            String::new()
        };
        lines.push(text);
        if sep == b' ' {
            return Ok(SmtpReply {
                code: line_code,
                lines,
            });
        } else if sep != b'-' {
            return Err("malformed SMTP reply separator".to_owned());
        }
    }

    Err("unterminated multiline SMTP reply".to_owned())
}

/// Applies RFC 5321 dot-stuffing and returns wire-safe `DATA` bytes ending with `\r\n.\r\n`.
pub fn dot_stuff_smtp_data(raw_eml: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_eml.len() + 64);
    let mut at_line_start = true;
    let mut idx = 0usize;
    while idx < raw_eml.len() {
        let b = raw_eml[idx];
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        if b == b'\n' {
            if !out.ends_with(b"\r") {
                out.push(b'\r');
            }
            out.push(b'\n');
            at_line_start = true;
        } else if b == b'\r' {
            if raw_eml.get(idx + 1) == Some(&b'\n') {
                out.extend_from_slice(b"\r\n");
                idx += 1;
            } else {
                out.extend_from_slice(b"\r\n");
            }
            at_line_start = true;
        } else {
            out.push(b);
            at_line_start = false;
        }
        idx += 1;
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

#[derive(Debug, Clone)]
pub enum SmtpAuthCredentials<'a> {
    Plain { username: &'a str, password: &'a str },
    XOAuth2 { username: &'a str, access_token: &'a str },
}

pub struct SmtpSendRequest<'a> {
    pub host: &'a str,
    pub port: u16,
    pub tls_mode: TlsMode,
    pub timeout: Duration,
    pub creds: SmtpAuthCredentials<'a>,
    pub from: &'a str,
    pub recipients: &'a [String],
    pub raw_eml: &'a [u8],
}

/// Strict-TLS SMTP Submission client (never transmits credentials over cleartext).
pub struct SmtpClient {
    stream: BufReader<StrictTlsStream>,
    pub bytes_sent: u64,
    pub extensions: Vec<String>,
}

impl SmtpClient {
    pub fn connect_and_send(
        connector: &StrictTlsConnector,
        req: SmtpSendRequest<'_>,
    ) -> Result<u64, String> {
        Self::connect_and_send_detailed(connector, req).map_err(|(_, e)| e)
    }

    /// Connects, authenticates, and submits over SMTP; returns `(bytes_sent, err)` on failure
    /// so the outbound audit ledger records every real packet even when auth or DATA fails.
    pub fn connect_and_send_detailed(
        connector: &StrictTlsConnector,
        req: SmtpSendRequest<'_>,
    ) -> Result<u64, (u64, String)> {
        let mut client = Self::connect_with_bytes(connector, req.host, req.port, req.tls_mode, req.timeout)?;
        if let Err(err) = client.authenticate(req.creds) {
            return Err((client.bytes_sent, err));
        }
        if let Err(err) = client.send_message(req.from, req.recipients, req.raw_eml) {
            return Err((client.bytes_sent, err));
        }
        client.quit();
        Ok(client.bytes_sent)
    }

    pub fn connect(
        connector: &StrictTlsConnector,
        host: &str,
        port: u16,
        tls_mode: TlsMode,
        timeout: Duration,
    ) -> Result<Self, String> {
        Self::connect_with_bytes(connector, host, port, tls_mode, timeout).map_err(|(_, e)| e)
    }

    fn connect_with_bytes(
        connector: &StrictTlsConnector,
        host: &str,
        port: u16,
        tls_mode: TlsMode,
        timeout: Duration,
    ) -> Result<Self, (u64, String)> {
        let mut bytes_sent = 0u64;
        let stream = match tls_mode {
            TlsMode::ImplicitTls => {
                let tls = connector
                    .connect_implicit_tls(host, port, timeout)
                    .map_err(|e| (0, e))?;
                let mut reader = BufReader::new(tls);
                let greet = read_smtp_reply(&mut reader).map_err(|e| (0, e))?;
                if greet.code != 220 {
                    return Err((
                        0,
                        format!("SMTP greeting rejected: {} {:?}", greet.code, greet.lines),
                    ));
                }
                reader
            }
            TlsMode::StartTls => {
                let tcp = connect_tcp_with_timeout(host, port, timeout).map_err(|e| (0, e))?;
                let mut reader = BufReader::new(tcp);
                let greet = read_smtp_reply(&mut reader).map_err(|e| (0, e))?;
                if greet.code != 220 {
                    return Err((0, format!("SMTP greeting rejected: {}", greet.code)));
                }
                let ehlo = b"EHLO tmail.local\r\n";
                reader
                    .get_mut()
                    .write_all(ehlo)
                    .and_then(|_| reader.get_mut().flush())
                    .map_err(|e| (bytes_sent, format!("SMTP EHLO write failed: {e}")))?;
                bytes_sent += ehlo.len() as u64;
                let ehlo_reply = read_smtp_reply(&mut reader).map_err(|e| (bytes_sent, e))?;
                let has_starttls = ehlo_reply
                    .lines
                    .iter()
                    .any(|l| l.trim().eq_ignore_ascii_case("STARTTLS"));
                if !has_starttls {
                    return Err((
                        bytes_sent,
                        format!(
                            "SMTP server `{host}:{port}` did not advertise STARTTLS (refusing cleartext)"
                        ),
                    ));
                }
                let stls = b"STARTTLS\r\n";
                reader
                    .get_mut()
                    .write_all(stls)
                    .and_then(|_| reader.get_mut().flush())
                    .map_err(|e| (bytes_sent, format!("SMTP STARTTLS write failed: {e}")))?;
                bytes_sent += stls.len() as u64;
                let stls_reply = read_smtp_reply(&mut reader).map_err(|e| (bytes_sent, e))?;
                if stls_reply.code != 220 {
                    return Err((
                        bytes_sent,
                        format!("SMTP STARTTLS rejected: {}", stls_reply.code),
                    ));
                }
                let tcp_back: TcpStream = reader.into_inner();
                let tls = connector
                    .upgrade_starttls(tcp_back, host, timeout)
                    .map_err(|e| (bytes_sent, e))?;
                BufReader::new(tls)
            }
        };

        let mut client = Self {
            stream,
            bytes_sent,
            extensions: Vec::new(),
        };
        let reply = client
            .command("EHLO tmail.local", &[250])
            .map_err(|e| (client.bytes_sent, e))?;
        client.extensions = reply
            .lines
            .into_iter()
            .map(|l| l.trim().to_ascii_uppercase())
            .collect();
        Ok(client)
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .get_mut()
            .write_all(bytes)
            .and_then(|_| self.stream.get_mut().flush())
            .map_err(|e| format!("SMTP write failed: {e}"))?;
        self.bytes_sent = self.bytes_sent.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn command(&mut self, cmd: &str, expected: &[u16]) -> Result<SmtpReply, String> {
        let wire = format!("{cmd}\r\n");
        self.write_bytes(wire.as_bytes())?;
        let reply = read_smtp_reply(&mut self.stream)?;
        if !expected.contains(&reply.code) {
            return Err(format!(
                "SMTP command failed (code {}): {}",
                reply.code,
                reply.lines.join(" | ")
            ));
        }
        Ok(reply)
    }

    pub fn authenticate(&mut self, creds: SmtpAuthCredentials<'_>) -> Result<(), String> {
        match creds {
            SmtpAuthCredentials::Plain { username, password } => {
                let mut raw = Zeroizing::new(Vec::new());
                raw.push(0);
                raw.extend_from_slice(username.as_bytes());
                raw.push(0);
                raw.extend_from_slice(password.as_bytes());
                let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&raw));
                let wire = Zeroizing::new(format!("AUTH PLAIN {}\r\n", b64.as_str()));
                self.write_bytes(wire.as_bytes())?;
                let reply = read_smtp_reply(&mut self.stream)?;
                if reply.code != 235 {
                    return Err(format!("SMTP AUTH PLAIN failed: {}", reply.code));
                }
            }
            SmtpAuthCredentials::XOAuth2 {
                username,
                access_token,
            } => {
                let raw = Zeroizing::new(format!(
                    "user={username}\x01auth=Bearer {access_token}\x01\x01"
                ));
                let b64 =
                    Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()));
                let wire = Zeroizing::new(format!("AUTH XOAUTH2 {}\r\n", b64.as_str()));
                self.write_bytes(wire.as_bytes())?;
                let reply = read_smtp_reply(&mut self.stream)?;
                if reply.code != 235 {
                    return Err(format!("SMTP AUTH XOAUTH2 failed: {}", reply.code));
                }
            }
        }
        Ok(())
    }

    pub fn send_message(
        &mut self,
        from: &str,
        recipients: &[String],
        raw_eml: &[u8],
    ) -> Result<(), String> {
        if recipients.is_empty() {
            return Err("cannot send SMTP message with zero recipients".to_owned());
        }
        validate_smtp_addr(from)?;
        let supports_smtputf8 = self.extensions.iter().any(|e| e.starts_with("SMTPUTF8"));
        let mail_cmd = if supports_smtputf8 {
            format!("MAIL FROM:<{from}> SMTPUTF8")
        } else {
            format!("MAIL FROM:<{from}>")
        };
        self.command(&mail_cmd, &[250])?;
        for rcpt in recipients {
            validate_smtp_addr(rcpt)?;
            self.command(&format!("RCPT TO:<{rcpt}>"), &[250, 251])?;
        }
        self.command("DATA", &[354])?;
        let stuffed = dot_stuff_smtp_data(raw_eml);
        self.write_bytes(&stuffed)?;
        let done = read_smtp_reply(&mut self.stream)?;
        if done.code != 250 {
            return Err(format!(
                "SMTP DATA rejected (code {}): {}",
                done.code,
                done.lines.join(" | ")
            ));
        }
        Ok(())
    }

    pub fn quit(&mut self) {
        let _ = self.command("QUIT", &[221]);
    }
}

fn validate_smtp_addr(addr: &str) -> Result<(), String> {
    if addr.is_empty() || addr.contains(['\r', '\n', '\0', '<', '>', ' ']) || !addr.contains('@') {
        return Err(format!("invalid or unsafe SMTP envelope address `{addr}`"));
    }
    Ok(())
}

fn read_smtp_reply<R: BufRead>(reader: &mut R) -> Result<SmtpReply, String> {
    let mut raw = Vec::new();
    for _ in 0..MAX_SMTP_REPLY_LINES {
        let mut line_buf = Vec::new();
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("SMTP read failed: {e}"))?;
        if avail.is_empty() {
            return Err("unexpected EOF from SMTP server".to_owned());
        }
        loop {
            let chunk = reader
                .fill_buf()
                .map_err(|e| format!("SMTP read failed: {e}"))?;
            if chunk.is_empty() {
                return Err("unexpected EOF mid-line from SMTP server".to_owned());
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                if line_buf.len() + pos + 1 > MAX_SMTP_LINE_BYTES {
                    return Err("SMTP reply line exceeds 8192 bytes".to_owned());
                }
                line_buf.extend_from_slice(&chunk[..pos + 1]);
                reader.consume(pos + 1);
                break;
            }
            if line_buf.len() + chunk.len() > MAX_SMTP_LINE_BYTES {
                return Err("SMTP reply line exceeds 8192 bytes".to_owned());
            }
            line_buf.extend_from_slice(chunk);
            let n = chunk.len();
            reader.consume(n);
        }
        raw.extend_from_slice(&line_buf);
        if line_buf.get(3) == Some(&b' ') {
            return parse_smtp_response_quota(&raw);
        }
    }
    Err("SMTP reply exceeded MAX_SMTP_REPLY_LINES".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_smtp_reply_and_dot_stuffs() {
        let raw = b"250-smtp.example.invalid\r\n250-SIZE 35882577\r\n250 STARTTLS\r\n";
        let reply = parse_smtp_response_quota(raw).expect("parse multiline");
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines.len(), 3);

        let stuffed = dot_stuff_smtp_data(b"Hello\r\n.hidden\r\nEnd");
        let text = String::from_utf8(stuffed).unwrap();
        assert!(text.contains("\r\n..hidden\r\n"));
        assert!(text.ends_with("\r\n.\r\n"));
    }

    #[test]
    fn rejects_mismatched_codes_and_oversized_smtp_replies() {
        assert!(parse_smtp_response_quota(b"250-ok\r\n550 bad\r\n").is_err());
        assert!(parse_smtp_response_quota(b"not-a-code\r\n").is_err());
        let too_many = "250-line\r\n".repeat(70);
        assert!(parse_smtp_response_quota(too_many.as_bytes()).is_err());
    }
}
