//! Explicit user-triggered DKIM verification over lightweight RFC 1035 DNS TXT
//! + `ring` signature verification (`EgressCategory::ManualDkimDns`).
//!
//! Strictly manual: zero DNS requests are ever issued automatically on mail open.

use base64::Engine as _;
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::EgressCategory;
use ring::signature;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_DNS_PACKET_BYTES: usize = 4096;
const MAX_DKIM_HEADER_BYTES: usize = 32 * 1024;

/// Verification outcome for manual DKIM inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimVerifyStatus {
    Pass,
    FailBodyHashMismatch,
    FailSignature,
    DnsKeyMissing,
    DnsNetworkError,
    UnsupportedOrMalformed,
}

/// Structured result + network telemetry emitted after manual DKIM check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualDkimReport {
    pub status: DkimVerifyStatus,
    pub domain: String,
    pub selector: String,
    pub algorithm: String,
    pub resolver_target: String,
    pub detail: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

impl ManualDkimReport {
    /// Converts this manual DNS lookup into an `outbound_ledger` audit row.
    pub fn to_ledger_entry(&self) -> OutboundLedgerEntry {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        OutboundLedgerEntry {
            id: 0,
            timestamp_ms: ts,
            category: EgressCategory::ManualDkimDns,
            target_host: if self.domain.is_empty() {
                self.resolver_target.clone()
            } else {
                format!("{}._domainkey.{}", self.selector, self.domain)
            },
            reason: format!("Manual DKIM check ({:?}): {}", self.status, self.detail),
            bytes_sent: self.bytes_sent,
            allowed: self.bytes_sent > 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedDkimHeader {
    pub algorithm: String,
    pub header_canon: CanonMode,
    pub body_canon: CanonMode,
    pub domain: String,
    pub selector: String,
    pub signed_headers: Vec<String>,
    pub body_hash_b64: String,
    pub signature_b64: String,
    pub body_length_limit: Option<usize>,
    pub signing_dkim_header: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonMode {
    Simple,
    Relaxed,
}

/// Runs explicit manual DKIM verification using the system DNS resolver (`/etc/resolv.conf`).
/// Never silently falls back to a hardcoded public resolver like `1.1.1.1:53`.
pub fn verify_dkim_manually(raw_eml: &[u8]) -> ManualDkimReport {
    let resolvers = detect_system_dns_addrs();
    verify_dkim_with_resolvers(raw_eml, &resolvers, Duration::from_secs(4))
}

/// Runs explicit manual DKIM verification using the configured custom/DoT/DoH DNS resolver
/// when enabled, otherwise falling back to the system DNS resolver list.
pub fn verify_dkim_with_network(
    raw_eml: &[u8],
    system_resolvers: &[SocketAddr],
    transport: &crate::network::NetworkTransportConfig,
    timeout: Duration,
) -> ManualDkimReport {
    if transport.dns.mode == mail_core::domain::DnsMode::System {
        return verify_dkim_with_resolvers(raw_eml, system_resolvers, timeout);
    }
    let (headers, body) = split_headers_and_body(raw_eml);
    let mode_label = format!("{:?}", transport.dns.mode);
    let parsed = match parse_dkim_signature(&headers) {
        Ok(p) => p,
        Err(reason) => {
            return ManualDkimReport {
                status: DkimVerifyStatus::UnsupportedOrMalformed,
                domain: String::new(),
                selector: String::new(),
                algorithm: String::new(),
                resolver_target: mode_label,
                detail: reason,
                bytes_sent: 0,
                bytes_received: 0,
            };
        }
    };

    let body_slice = canonicalize_body(body, parsed.body_canon);
    if let Some(limit) = parsed.body_length_limit {
        if limit == 0 || limit < body_slice.len() {
            return ManualDkimReport {
                status: DkimVerifyStatus::FailBodyHashMismatch,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: mode_label,
                detail: format!(
                    "DKIM l={limit} body length limit leaves unsigned trailing content (body={} bytes)",
                    body_slice.len()
                ),
                bytes_sent: 0,
                bytes_received: 0,
            };
        }
    }
    let expected_bh = match base64::engine::general_purpose::STANDARD
        .decode(clean_b64(&parsed.body_hash_b64))
    {
        Ok(b) => b,
        Err(_) => {
            return ManualDkimReport {
                status: DkimVerifyStatus::UnsupportedOrMalformed,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: mode_label,
                detail: "Malformed base64 body hash (bh=)".to_owned(),
                bytes_sent: 0,
                bytes_received: 0,
            };
        }
    };
    let actual_bh = Sha256::digest(&body_slice);
    if actual_bh.as_slice() != expected_bh.as_slice() {
        return ManualDkimReport {
            status: DkimVerifyStatus::FailBodyHashMismatch,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: mode_label,
            detail: "Body SHA-256 mismatch against DKIM bh= tag".to_owned(),
            bytes_sent: 0,
            bytes_received: 0,
        };
    }

    let qname = format!("{}._domainkey.{}", parsed.selector, parsed.domain);
    let (txt_records, resolver_label, sent, recv) =
        match crate::network::query_txt_records_with_transport(&qname, transport, timeout) {
            Ok(res) => res,
            Err(err) => {
                return ManualDkimReport {
                    status: DkimVerifyStatus::DnsNetworkError,
                    domain: parsed.domain,
                    selector: parsed.selector,
                    algorithm: parsed.algorithm,
                    resolver_target: mode_label,
                    detail: format!("Custom DNS TXT lookup failed for `{qname}`: {err}"),
                    bytes_sent: 0,
                    bytes_received: 0,
                };
            }
        };
    let Some(pub_key_b64) = txt_records.iter().find_map(|txt| extract_dkim_p_tag(txt)) else {
        return ManualDkimReport {
            status: DkimVerifyStatus::DnsKeyMissing,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: resolver_label,
            detail: format!("TXT record for `{qname}` missing p= public key"),
            bytes_sent: sent,
            bytes_received: recv,
        };
    };
    let Ok(pub_key_der) = base64::engine::general_purpose::STANDARD.decode(clean_b64(&pub_key_b64))
    else {
        return ManualDkimReport {
            status: DkimVerifyStatus::UnsupportedOrMalformed,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: resolver_label,
            detail: "Malformed base64 DKIM public key (p=)".to_owned(),
            bytes_sent: sent,
            bytes_received: recv,
        };
    };
    let Ok(sig_bytes) =
        base64::engine::general_purpose::STANDARD.decode(clean_b64(&parsed.signature_b64))
    else {
        return ManualDkimReport {
            status: DkimVerifyStatus::UnsupportedOrMalformed,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: resolver_label,
            detail: "Malformed base64 signature (b=)".to_owned(),
            bytes_sent: sent,
            bytes_received: recv,
        };
    };
    let signing_input = build_dkim_signing_input(&headers, &parsed);
    let verified = match parsed.algorithm.as_str() {
        "ed25519-sha256" => {
            let raw_ed = unwrap_ed25519_key(&pub_key_der);
            signature::UnparsedPublicKey::new(&signature::ED25519, raw_ed)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .is_ok()
        }
        "rsa-sha256" => {
            let rsa_pkcs1 = unwrap_rsa_spki_to_pkcs1(&pub_key_der);
            signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, rsa_pkcs1)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .is_ok()
        }
        other => {
            return ManualDkimReport {
                status: DkimVerifyStatus::UnsupportedOrMalformed,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: other.to_owned(),
                resolver_target: resolver_label,
                detail: format!("Unsupported DKIM algorithm `{other}`"),
                bytes_sent: sent,
                bytes_received: recv,
            };
        }
    };
    if verified {
        ManualDkimReport {
            status: DkimVerifyStatus::Pass,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: resolver_label,
            detail: format!("Cryptographic DKIM `{qname}` verified cleanly"),
            bytes_sent: sent,
            bytes_received: recv,
        }
    } else {
        ManualDkimReport {
            status: DkimVerifyStatus::FailSignature,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: resolver_label,
            detail: "DKIM signature verification failed".to_owned(),
            bytes_sent: sent,
            bytes_received: recv,
        }
    }
}

/// Runs explicit manual DKIM verification against an explicit list of DNS UDP resolvers
/// in priority order. If a resolver responds (even with no TXT / NXDOMAIN), returns immediately;
/// if a resolver times out or is unreachable, tries the next resolver.
pub fn verify_dkim_with_resolvers(
    raw_eml: &[u8],
    resolvers: &[SocketAddr],
    timeout: Duration,
) -> ManualDkimReport {
    if resolvers.is_empty() {
        let (headers, _) = split_headers_and_body(raw_eml);
        let parsed = parse_dkim_signature(&headers).ok();
        return ManualDkimReport {
            status: DkimVerifyStatus::DnsNetworkError,
            domain: parsed.as_ref().map(|p| p.domain.clone()).unwrap_or_default(),
            selector: parsed.as_ref().map(|p| p.selector.clone()).unwrap_or_default(),
            algorithm: parsed.as_ref().map(|p| p.algorithm.clone()).unwrap_or_default(),
            resolver_target: "none".to_owned(),
            detail: "No system DNS resolver detected; refusing to fall back to hardcoded 1.1.1.1:53".to_owned(),
            bytes_sent: 0,
            bytes_received: 0,
        };
    }

    let mut last_net_err: Option<ManualDkimReport> = None;
    for &resolver in resolvers {
        let rep = verify_dkim_with_dns_server(raw_eml, resolver, timeout);
        if rep.status == DkimVerifyStatus::DnsNetworkError {
            last_net_err = Some(rep);
            continue;
        }
        return rep;
    }
    last_net_err.expect("resolvers is non-empty")
}

/// Runs explicit manual DKIM verification against an explicit DNS UDP server (used in tests and custom resolver).
pub fn verify_dkim_with_dns_server(
    raw_eml: &[u8],
    dns_addr: SocketAddr,
    timeout: Duration,
) -> ManualDkimReport {
    let (headers, body) = split_headers_and_body(raw_eml);
    let parsed = match parse_dkim_signature(&headers) {
        Ok(p) => p,
        Err(reason) => {
            return ManualDkimReport {
                status: DkimVerifyStatus::UnsupportedOrMalformed,
                domain: String::new(),
                selector: String::new(),
                algorithm: String::new(),
                resolver_target: dns_addr.to_string(),
                detail: reason,
                bytes_sent: 0,
                bytes_received: 0,
            };
        }
    };

    // 1. Canonicalize body and verify `bh=` locally before sending any DNS packet.
    let body_slice = canonicalize_body(body, parsed.body_canon);
    if let Some(limit) = parsed.body_length_limit {
        if limit == 0 || limit < body_slice.len() {
            return ManualDkimReport {
                status: DkimVerifyStatus::FailBodyHashMismatch,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: dns_addr.to_string(),
                detail: format!(
                    "DKIM l={limit} body length limit leaves unsigned trailing content (body={} bytes)",
                    body_slice.len()
                ),
                bytes_sent: 0,
                bytes_received: 0,
            };
        }
    }
    let expected_bh = match base64::engine::general_purpose::STANDARD.decode(
        clean_b64(&parsed.body_hash_b64),
    ) {
        Ok(b) => b,
        Err(_) => {
            return ManualDkimReport {
                status: DkimVerifyStatus::UnsupportedOrMalformed,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: dns_addr.to_string(),
                detail: "Malformed base64 body hash (bh=)".to_owned(),
                bytes_sent: 0,
                bytes_received: 0,
            };
        }
    };
    let actual_bh = Sha256::digest(&body_slice);
    if actual_bh.as_slice() != expected_bh.as_slice() {
        return ManualDkimReport {
            status: DkimVerifyStatus::FailBodyHashMismatch,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: dns_addr.to_string(),
            detail: "Body SHA-256 mismatch against DKIM bh= tag".to_owned(),
            bytes_sent: 0,
            bytes_received: 0,
        };
    }

    // 2. Query `<selector>._domainkey.<domain>` TXT over UDP RFC 1035 with random TXID.
    let qname = format!("{}._domainkey.{}", parsed.selector, parsed.domain);
    let mut tx_bytes = [0u8; 2];
    let tx_id = if getrandom::fill(&mut tx_bytes).is_ok() {
        u16::from_be_bytes(tx_bytes)
    } else {
        0x5A1Eu16
    };
    let query = build_dns_txt_query(&qname, tx_id);
    let (txt_records, sent, recv) = match query_dns_txt_udp(dns_addr, &query, tx_id, timeout) {
        Ok((recs, s, r)) => (recs, s, r),
        Err(DnsQueryError::Network(err)) => {
            return ManualDkimReport {
                status: DkimVerifyStatus::DnsNetworkError,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: dns_addr.to_string(),
                detail: format!("DNS network/timeout error via {dns_addr}: {err}"),
                bytes_sent: query.len() as u64,
                bytes_received: 0,
            };
        }
        Err(DnsQueryError::KeyMissing(err)) => {
            return ManualDkimReport {
                status: DkimVerifyStatus::DnsKeyMissing,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: dns_addr.to_string(),
                detail: err,
                bytes_sent: query.len() as u64,
                bytes_received: 0,
            };
        }
    };

    let Some(pub_key_b64) = txt_records.iter().find_map(|txt| extract_dkim_p_tag(txt)) else {
        return ManualDkimReport {
            status: DkimVerifyStatus::DnsKeyMissing,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: dns_addr.to_string(),
            detail: format!("No valid DKIM `p=` key found at `{qname}`"),
            bytes_sent: sent,
            bytes_received: recv,
        };
    };

    let pub_key_der = match base64::engine::general_purpose::STANDARD.decode(clean_b64(&pub_key_b64))
    {
        Ok(k) if !k.is_empty() => k,
        _ => {
            return ManualDkimReport {
                status: DkimVerifyStatus::DnsKeyMissing,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: dns_addr.to_string(),
                detail: "Revoked or malformed DKIM `p=` public key".to_owned(),
                bytes_sent: sent,
                bytes_received: recv,
            };
        }
    };

    let sig_bytes = match base64::engine::general_purpose::STANDARD.decode(
        clean_b64(&parsed.signature_b64),
    ) {
        Ok(s) => s,
        Err(_) => {
            return ManualDkimReport {
                status: DkimVerifyStatus::UnsupportedOrMalformed,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: parsed.algorithm,
                resolver_target: dns_addr.to_string(),
                detail: "Malformed base64 signature (b=)".to_owned(),
                bytes_sent: sent,
                bytes_received: recv,
            };
        }
    };

    let signing_input = build_dkim_signing_input(&headers, &parsed);
    let verified = match parsed.algorithm.as_str() {
        "ed25519-sha256" => {
            let raw_ed = unwrap_ed25519_key(&pub_key_der);
            signature::UnparsedPublicKey::new(&signature::ED25519, raw_ed)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .is_ok()
        }
        "rsa-sha256" => {
            let rsa_pkcs1 = unwrap_rsa_spki_to_pkcs1(&pub_key_der);
            signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, rsa_pkcs1)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .is_ok()
        }
        other => {
            return ManualDkimReport {
                status: DkimVerifyStatus::UnsupportedOrMalformed,
                domain: parsed.domain,
                selector: parsed.selector,
                algorithm: other.to_owned(),
                resolver_target: dns_addr.to_string(),
                detail: format!("Unsupported DKIM algorithm `{other}`"),
                bytes_sent: sent,
                bytes_received: recv,
            };
        }
    };

    if verified {
        ManualDkimReport {
            status: DkimVerifyStatus::Pass,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: dns_addr.to_string(),
            detail: format!("Cryptographic DKIM `{}` verified cleanly", qname),
            bytes_sent: sent,
            bytes_received: recv,
        }
    } else {
        ManualDkimReport {
            status: DkimVerifyStatus::FailSignature,
            domain: parsed.domain,
            selector: parsed.selector,
            algorithm: parsed.algorithm,
            resolver_target: dns_addr.to_string(),
            detail: "DKIM cryptographic signature verification failed".to_owned(),
            bytes_sent: sent,
            bytes_received: recv,
        }
    }
}

fn split_headers_and_body(raw: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| (p, p + 2)));

    let (hdr_bytes, body) = match split_pos {
        Some((h_end, b_start)) => (&raw[..h_end], &raw[b_start..]),
        None => (raw, &[][..]),
    };
    let hdr_str = String::from_utf8_lossy(&hdr_bytes[..hdr_bytes.len().min(MAX_DKIM_HEADER_BYTES)]);

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in hdr_str.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, val)) = headers.last_mut() {
                val.push_str("\r\n");
                val.push_str(line);
            }
        } else if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), val.to_owned()));
        }
    }
    (headers, body)
}

fn parse_dkim_signature(headers: &[(String, String)]) -> Result<ParsedDkimHeader, String> {
    let (_, raw_val) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("DKIM-Signature"))
        .ok_or_else(|| "No DKIM-Signature header present in message".to_owned())?;

    let mut algorithm = String::new();
    let mut header_canon = CanonMode::Simple;
    let mut body_canon = CanonMode::Simple;
    let mut domain = String::new();
    let mut selector = String::new();
    let mut signed_headers = Vec::new();
    let mut body_hash_b64 = String::new();
    let mut signature_b64 = String::new();
    let mut body_length_limit = None;

    for part in raw_val.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "a" => algorithm = val.to_ascii_lowercase(),
            "c" => {
                let mut modes = val.split('/');
                if let Some(hc) = modes.next() {
                    header_canon = if hc.eq_ignore_ascii_case("relaxed") {
                        CanonMode::Relaxed
                    } else {
                        CanonMode::Simple
                    };
                }
                body_canon = match modes.next() {
                    Some(bc) if bc.eq_ignore_ascii_case("relaxed") => CanonMode::Relaxed,
                    _ => CanonMode::Simple,
                };
            }
            "d" => domain = val.to_ascii_lowercase(),
            "s" => selector = val.to_owned(),
            "h" => {
                signed_headers = val
                    .split(':')
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect();
            }
            "bh" => body_hash_b64 = val.to_owned(),
            "b" => signature_b64 = val.to_owned(),
            "l" => body_length_limit = val.parse::<usize>().ok(),
            _ => {}
        }
    }

    if domain.is_empty()
        || selector.is_empty()
        || algorithm.is_empty()
        || body_hash_b64.is_empty()
        || signature_b64.is_empty()
        || signed_headers.is_empty()
    {
        return Err("Incomplete DKIM-Signature tags (missing d/s/a/h/bh/b)".to_owned());
    }
    if !signed_headers.iter().any(|h| h == "from") {
        return Err("DKIM-Signature h= tag must include `from` header".to_owned());
    }

    // Strip value of `b=` while preserving tag formatting for signature verification.
    let signing_dkim_header = strip_b_tag_value(raw_val);

    Ok(ParsedDkimHeader {
        algorithm,
        header_canon,
        body_canon,
        domain,
        selector,
        signed_headers,
        body_hash_b64,
        signature_b64,
        body_length_limit,
        signing_dkim_header,
    })
}

fn strip_b_tag_value(raw_val: &str) -> String {
    let mut out = String::with_capacity(raw_val.len());
    let mut rest = raw_val;
    loop {
        if let Some(pos) = rest.find("b=") {
            let before_ok = pos == 0
                || rest[..pos]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c == ';' || c.is_ascii_whitespace());
            if before_ok {
                out.push_str(&rest[..pos + 2]);
                let after = &rest[pos + 2..];
                if let Some(semi) = after.find(';') {
                    out.push_str(&after[semi..]);
                }
                break;
            } else {
                out.push_str(&rest[..pos + 2]);
                rest = &rest[pos + 2..];
            }
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

fn canonicalize_body(raw: &[u8], mode: CanonMode) -> Vec<u8> {
    let normalized = String::from_utf8_lossy(raw).replace("\r\n", "\n");
    let mut lines: Vec<String> = normalized
        .split('\n')
        .map(|line| match mode {
            CanonMode::Simple => line.to_owned(),
            CanonMode::Relaxed => {
                let trimmed_end = line.trim_end_matches([' ', '\t']);
                collapse_wsp(trimmed_end)
            }
        })
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return match mode {
            CanonMode::Simple => b"\r\n".to_vec(),
            CanonMode::Relaxed => Vec::new(),
        };
    }
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out.into_bytes()
}

fn collapse_wsp(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_wsp = false;
    for ch in s.chars() {
        if ch == ' ' || ch == '\t' {
            if !in_wsp {
                out.push(' ');
                in_wsp = true;
            }
        } else {
            out.push(ch);
            in_wsp = false;
        }
    }
    out
}

fn build_dkim_signing_input(headers: &[(String, String)], dkim: &ParsedDkimHeader) -> String {
    let mut out = String::new();
    let mut consumed = vec![false; headers.len()];
    for wanted in &dkim.signed_headers {
        // RFC 6376 selects headers bottom-up on duplicates.
        if let Some((idx, (k, v))) = headers
            .iter()
            .enumerate()
            .rev()
            .find(|(i, (k, _))| !consumed[*i] && k.eq_ignore_ascii_case(wanted))
        {
            consumed[idx] = true;
            out.push_str(&canonicalize_header_line(k, v, dkim.header_canon));
            out.push_str("\r\n");
        }
    }
    out.push_str(&canonicalize_header_line(
        "DKIM-Signature",
        &dkim.signing_dkim_header,
        dkim.header_canon,
    ));
    out
}

fn canonicalize_header_line(name: &str, value: &str, mode: CanonMode) -> String {
    match mode {
        CanonMode::Simple => format!("{name}:{value}"),
        CanonMode::Relaxed => {
            let unfolded = value.replace("\r\n", " ").replace('\n', " ");
            let collapsed = collapse_wsp(&unfolded);
            format!("{}:{}", name.to_ascii_lowercase(), collapsed.trim())
        }
    }
}

fn clean_b64(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

/// Encodes an RFC 1035 DNS TXT query (`QTYPE = 16`, `QCLASS = 1`).
pub fn build_dns_txt_query(qname: &str, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in qname.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        pkt.push(len as u8);
        pkt.extend_from_slice(&bytes[..len]);
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    pkt
}

/// Parses TXT answer records from a DNS wire packet with compression loop safety.
pub fn parse_dns_txt_response(pkt: &[u8], expected_tx_id: u16) -> Result<Vec<String>, String> {
    if pkt.len() < 12 {
        return Err("DNS packet shorter than 12 bytes".to_owned());
    }
    let rx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if rx_id != expected_tx_id {
        return Err("DNS transaction ID mismatch".to_owned());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS server returned RCODE={rcode}"));
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        off = off.checked_add(4).filter(|&end| end <= pkt.len()).ok_or("DNS question truncated")?;
    }

    let mut txts = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            return Err("DNS answer RR truncated".to_owned());
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlength = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        let rdata_end = off.checked_add(rdlength).filter(|&end| end <= pkt.len()).ok_or("DNS RDATA out of bounds")?;
        if rtype == 16 {
            let mut pos = off;
            let mut joined = String::new();
            while pos < rdata_end {
                let seg_len = pkt[pos] as usize;
                pos += 1;
                if pos + seg_len > rdata_end {
                    return Err("DNS TXT chunk length out of bounds".to_owned());
                }
                joined.push_str(&String::from_utf8_lossy(&pkt[pos..pos + seg_len]));
                pos += seg_len;
            }
            if !joined.is_empty() {
                txts.push(joined);
            }
        }
        off = rdata_end;
    }
    Ok(txts)
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    while off < pkt.len() {
        let len = pkt[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return Err("Truncated DNS compression pointer".to_owned());
            }
            return Ok(off + 2);
        }
        jumps += 1;
        if jumps > 64 {
            return Err("DNS name exceeds label count limit".to_owned());
        }
        off = off
            .checked_add(1 + len as usize)
            .filter(|&p| p <= pkt.len())
            .ok_or_else(|| "DNS label out of bounds".to_owned())?;
    }
    Err("Unterminated DNS name".to_owned())
}

enum DnsQueryError {
    Network(String),
    KeyMissing(String),
}

fn query_dns_txt_udp(
    dns_addr: SocketAddr,
    query: &[u8],
    tx_id: u16,
    timeout: Duration,
) -> Result<(Vec<String>, u64, u64), DnsQueryError> {
    let bind_addr = if dns_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)
        .map_err(|e| DnsQueryError::Network(format!("bind DNS UDP socket: {e}")))?;
    sock.connect(dns_addr)
        .map_err(|e| DnsQueryError::Network(format!("connect DNS UDP socket to {dns_addr}: {e}")))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| DnsQueryError::Network(format!("set DNS read timeout: {e}")))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| DnsQueryError::Network(format!("set DNS write timeout: {e}")))?;

    let sent = sock
        .send(query)
        .map_err(|e| DnsQueryError::Network(format!("send DNS query to {dns_addr}: {e}")))?
        as u64;
    let mut buf = [0u8; MAX_DNS_PACKET_BYTES];
    let n = sock
        .recv(&mut buf)
        .map_err(|e| DnsQueryError::Network(format!("receive DNS response from {dns_addr}: {e}")))?;
    if n >= 12 && (buf[2] & 0x02) != 0 {
        // RFC 1035 §4.2.2 TCP fallback when TC (truncated) bit is set.
        use std::io::{Read, Write};
        let mut tcp = std::net::TcpStream::connect_timeout(&dns_addr, timeout)
            .map_err(|e| DnsQueryError::Network(format!("DNS TCP fallback connect: {e}")))?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
        let len_b = (query.len() as u16).to_be_bytes();
        tcp.write_all(&len_b)
            .and_then(|()| tcp.write_all(query))
            .and_then(|()| tcp.flush())
            .map_err(|e| DnsQueryError::Network(format!("DNS TCP fallback write: {e}")))?;
        let mut rlen_b = [0u8; 2];
        tcp.read_exact(&mut rlen_b)
            .map_err(|e| DnsQueryError::Network(format!("DNS TCP fallback length read: {e}")))?;
        let rlen = u16::from_be_bytes(rlen_b) as usize;
        let mut body = vec![0u8; rlen];
        tcp.read_exact(&mut body)
            .map_err(|e| DnsQueryError::Network(format!("DNS TCP fallback body read: {e}")))?;
        let txts = parse_dns_txt_response(&body, tx_id).map_err(DnsQueryError::KeyMissing)?;
        return Ok((txts, sent + (2 + query.len()) as u64, n as u64 + (2 + rlen) as u64));
    }
    let txts = parse_dns_txt_response(&buf[..n], tx_id).map_err(DnsQueryError::KeyMissing)?;
    Ok((txts, sent, n as u64))
}

fn extract_dkim_p_tag(txt: &str) -> Option<String> {
    for part in txt.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == "p" {
                let cleaned = clean_b64(v);
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

fn unwrap_ed25519_key(spki_or_raw: &[u8]) -> &[u8] {
    // 12-byte ASN.1 Ed25519 SPKI prefix: 30 2A 30 05 06 03 2B 65 70 03 21 00
    if spki_or_raw.len() == 44 && spki_or_raw[10..12] == [0x21, 0x00] {
        &spki_or_raw[12..]
    } else {
        spki_or_raw
    }
}

fn unwrap_rsa_spki_to_pkcs1(der: &[u8]) -> &[u8] {
    // Expect SEQUENCE { AlgorithmIdentifier SEQUENCE, BIT STRING (0x03, len, 0x00 unused-bits, PKCS#1...) }
    let Some((_, seq_inner)) = read_der_tlv(der, 0x30) else {
        return der;
    };
    let Some((alg_len, _)) = read_der_tlv(seq_inner, 0x30) else {
        return der;
    };
    if alg_len >= seq_inner.len() {
        return der;
    }
    let Some((_, bit_inner)) = read_der_tlv(&seq_inner[alg_len..], 0x03) else {
        return der;
    };
    if bit_inner.len() > 1 && bit_inner[0] == 0x00 {
        &bit_inner[1..]
    } else {
        der
    }
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(usize, &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return None;
    }
    let first_len = input[1];
    let (hdr_len, content_len) = if first_len < 0x80 {
        (2usize, first_len as usize)
    } else {
        let num_octets = (first_len & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };
    let end = hdr_len.checked_add(content_len)?;
    if end > input.len() {
        return None;
    }
    Some((end, &input[hdr_len..end]))
}

fn detect_system_dns_addrs() -> Vec<SocketAddr> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut out = Vec::new();
    #[cfg(unix)]
    {
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                let trimmed = line.split('#').next().unwrap_or("").trim();
                let Some(rest) = trimmed.strip_prefix("nameserver") else {
                    continue;
                };
                if !rest.starts_with(char::is_whitespace) {
                    continue;
                }
                if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                    if !ip.is_unspecified() {
                        let addr = SocketAddr::new(ip, 53);
                        if !out.contains(&addr) {
                            out.push(addr);
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn build_txt_dns_reply(query: &[u8], txt_value: Option<&str>) -> Vec<u8> {
        let mut resp = Vec::new();
        resp.extend_from_slice(&query[..2]); // TxID
        if txt_value.is_some() {
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // Standard response, NOERROR
            resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        } else {
            resp.extend_from_slice(&0x8183u16.to_be_bytes()); // NXDOMAIN
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
        }
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&query[12..]); // Echo question section

        if let Some(txt) = txt_value {
            resp.extend_from_slice(&0xC00Cu16.to_be_bytes()); // Pointer to offset 12
            resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&300u32.to_be_bytes()); // TTL
            let bytes = txt.as_bytes();
            let rdlen = (1 + bytes.len()) as u16;
            resp.extend_from_slice(&rdlen.to_be_bytes());
            resp.push(bytes.len() as u8);
            resp.extend_from_slice(bytes);
        }
        resp
    }

    #[test]
    fn manual_dkim_ed25519_verifies_via_local_dns_and_rejects_tampering() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());

        let body = b"Quarterly report encrypted payload.\r\n";
        let bh_b64 = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body));

        let dkim_prefix = format!(
            " v=1; a=ed25519-sha256; c=relaxed/relaxed; d=partner.invalid; s=sel2026; h=from:subject; bh={bh_b64}; b="
        );
        let headers = vec![
            ("From".to_owned(), " Elena <elena@partner.invalid>".to_owned()),
            ("Subject".to_owned(), " Phase 4 DKIM Verification".to_owned()),
        ];
        let parsed_stub = ParsedDkimHeader {
            algorithm: "ed25519-sha256".to_owned(),
            header_canon: CanonMode::Relaxed,
            body_canon: CanonMode::Relaxed,
            domain: "partner.invalid".to_owned(),
            selector: "sel2026".to_owned(),
            signed_headers: vec!["from".to_owned(), "subject".to_owned()],
            body_hash_b64: bh_b64.clone(),
            signature_b64: String::new(),
            body_length_limit: None,
            signing_dkim_header: dkim_prefix.clone(),
        };
        let signing_input = build_dkim_signing_input(&headers, &parsed_stub);
        let sig_b64 =
            base64::engine::general_purpose::STANDARD.encode(kp.sign(signing_input.as_bytes()).as_ref());

        let eml = format!(
            "DKIM-Signature:{dkim_prefix}{sig_b64}\r\nFrom: Elena <elena@partner.invalid>\r\nSubject: Phase 4 DKIM Verification\r\n\r\nQuarterly report encrypted payload.\r\n"
        );

        let dns_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let txt_record = format!("v=DKIM1; k=ed25519; p={pub_b64}");

        let srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            // Serve 1 valid query
            let (n, peer) = dns_sock.recv_from(&mut buf).unwrap();
            let reply = build_txt_dns_reply(&buf[..n], Some(&txt_record));
            dns_sock.send_to(&reply, peer).unwrap();

            // Serve 1 NXDOMAIN query
            let (n2, peer2) = dns_sock.recv_from(&mut buf).unwrap();
            let reply2 = build_txt_dns_reply(&buf[..n2], None);
            dns_sock.send_to(&reply2, peer2).unwrap();
        });

        let ok_res = verify_dkim_with_dns_server(eml.as_bytes(), dns_addr, Duration::from_secs(2));
        assert_eq!(ok_res.status, DkimVerifyStatus::Pass, "{ok_res:?}");
        assert!(ok_res.bytes_sent > 0);
        let ledger = ok_res.to_ledger_entry();
        assert_eq!(ledger.category, EgressCategory::ManualDkimDns);

        // Tampered body must fail locally before DNS lookup
        let tampered_body = eml.replace("Quarterly report", "Altered report");
        let bad_bh = verify_dkim_with_dns_server(
            tampered_body.as_bytes(),
            dns_addr,
            Duration::from_secs(2),
        );
        assert_eq!(bad_bh.status, DkimVerifyStatus::FailBodyHashMismatch);
        assert_eq!(bad_bh.bytes_sent, 0);

        // Missing DNS key -> DnsKeyMissing
        let missing = verify_dkim_with_dns_server(eml.as_bytes(), dns_addr, Duration::from_secs(2));
        assert_eq!(missing.status, DkimVerifyStatus::DnsKeyMissing);

        // Empty resolver list must NOT fall back to hardcoded 1.1.1.1:53.
        let no_dns = verify_dkim_with_resolvers(eml.as_bytes(), &[], Duration::from_secs(1));
        assert_eq!(no_dns.status, DkimVerifyStatus::DnsNetworkError);
        assert_eq!(no_dns.bytes_sent, 0);
        assert_eq!(no_dns.resolver_target, "none");

        srv.join().unwrap();
    }

    #[test]
    fn rejects_missing_from_and_body_length_truncation() {
        let missing_from = "DKIM-Signature: v=1; a=ed25519-sha256; d=a.invalid; s=s1; h=subject; bh=AAAA; b=BBBB\r\nSubject: Hi\r\n\r\nBody";
        let rep = verify_dkim_with_dns_server(
            missing_from.as_bytes(),
            "127.0.0.1:9".parse().unwrap(),
            Duration::from_millis(50),
        );
        assert_eq!(rep.status, DkimVerifyStatus::UnsupportedOrMalformed);
        assert!(rep.detail.contains("from"));

        let trunc_l = "DKIM-Signature: v=1; a=ed25519-sha256; d=a.invalid; s=s1; h=from:subject; l=4; bh=AAAA; b=BBBB\r\nFrom: a@a.invalid\r\nSubject: Hi\r\n\r\nBody with unsigned tail";
        let rep2 = verify_dkim_with_dns_server(
            trunc_l.as_bytes(),
            "127.0.0.1:9".parse().unwrap(),
            Duration::from_millis(50),
        );
        assert_eq!(rep2.status, DkimVerifyStatus::FailBodyHashMismatch);
        assert!(rep2.detail.contains("unsigned trailing"));
    }
}
