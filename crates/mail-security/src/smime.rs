//! Pure-Rust S/MIME 4.0 (RFC 8551) CMS `SignedData` + `AuthEnvelopedData` (RFC 5083 / 8103),
//! X.509 v3 PEM certificate generation & parsing, RFC 9788 Protected Headers,
//! and mandatory post-decryption attachment re-scanning.

use crate::openpgp::{
    DecryptedMailReport, ProtectedEmailInput, SignatureAuditStatus, build_rfc9788_inner_mime,
    extract_all_header_values, extract_header_value, finalize_decrypted_mail_report,
    sanitize_hdr, x25519_checked, x25519_public,
};
use crate::scanner::ScannerConfig;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    KeyPair as RcgenKeyPair, KeyUsagePurpose, PKCS_ED25519, SanType,
};
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_DER_DEPTH: usize = 32;

// Standard OIDs encoded in DER value bytes.
const OID_CMS_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_CMS_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_CMS_AUTH_ENVELOPED_DATA: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17];
const OID_X25519: &[u8] = &[0x2B, 0x65, 0x6E];
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_CHACHA20_POLY1305: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x03, 0x12];
// Custom X.509 v3 extension OID carrying the companion X25519 encryption public key (1.3.6.1.4.1.59999.1.1).
const OID_TMAIL_X25519_EXT_U64: &[u64] = &[1, 3, 6, 1, 4, 1, 59999, 1, 1];
const OID_TMAIL_X25519_EXT_DER: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xD4, 0x5F, 0x01, 0x01];

// Legacy weak OIDs rejected with UnsupportedLegacyAlgorithm.
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_SHA1_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
const OID_MD5: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05];
const OID_3DES_CBC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSmimeCert {
    pub email: String,
    pub subject_cn: String,
    pub issuer_cn: String,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub algorithm: String,
    pub ed25519_pub: Option<[u8; 32]>,
    pub x25519_pub: Option<[u8; 32]>,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub cert_der: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SmimeSecretKeyBundle {
    pub fingerprint_sha256: String,
    pub email: String,
    pub ed25519_pkcs8: Vec<u8>,
    pub x25519_priv: [u8; 32],
    pub cert_pem: String,
}

impl std::fmt::Debug for SmimeSecretKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmimeSecretKeyBundle")
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GeneratedSmimeIdentity {
    #[zeroize(skip)]
    pub parsed: ParsedSmimeCert,
    #[zeroize(skip)]
    pub cert_pem: String,
    pub secret: SmimeSecretKeyBundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DerNode<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
    children: Vec<DerNode<'a>>,
}

struct ParsedSmimeCertExt {
    cert: ParsedSmimeCert,
    subject_raw: Vec<u8>,
    is_ca: bool,
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let slice = &be[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

fn encode_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 5);
    out.push(tag);
    encode_der_len(val.len(), &mut out);
    out.extend_from_slice(val);
    out
}

fn der_concat(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut inner = Vec::with_capacity(total);
    for p in parts {
        inner.extend_from_slice(p);
    }
    encode_tlv(tag, &inner)
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    der_concat(0x30, parts)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    der_concat(0x31, parts)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    encode_tlv(0x06, oid_bytes)
}

fn der_octet(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(0x04, bytes)
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let mut raw = v.to_be_bytes().to_vec();
    while raw.len() > 1 && raw[0] == 0 {
        raw.remove(0);
    }
    if raw[0] & 0x80 != 0 {
        raw.insert(0, 0);
    }
    encode_tlv(0x02, &raw)
}

fn der_context(idx: u8, constructed: bool, val: &[u8]) -> Vec<u8> {
    let tag = 0x80 | if constructed { 0x20 } else { 0x00 } | (idx & 0x1F);
    encode_tlv(tag, val)
}

fn parse_der_tlv(input: &[u8], depth: usize) -> Result<(DerNode<'_>, &[u8]), String> {
    if depth > MAX_DER_DEPTH {
        return Err("DER nesting depth exceeded 32 limit".to_owned());
    }
    if input.len() < 2 {
        return Err("truncated DER TLV".to_owned());
    }
    let tag = input[0];
    let len_b = input[1];
    let (len, hdr_len) = if len_b < 0x80 {
        (usize::from(len_b), 2usize)
    } else {
        let count = usize::from(len_b & 0x7F);
        if count == 0 || count > 8 || input.len() < 2 + count {
            return Err("invalid or unsupported DER length".to_owned());
        }
        if count > 1 && input[2] == 0 {
            return Err("non-minimal DER length encoding".to_owned());
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = l
                .checked_mul(256)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or_else(|| "DER length overflows usize".to_owned())?;
        }
        if l < 0x80 {
            return Err("non-minimal DER long-form length".to_owned());
        }
        (l, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER element length overflow".to_owned())?;
    if input.len() < end {
        return Err("DER element length exceeds buffer".to_owned());
    }
    let val = &input[hdr_len..end];
    let raw = &input[..end];
    let rest = &input[end..];
    let is_constructed = (tag & 0x20) != 0;
    let mut children = Vec::new();
    if is_constructed {
        let mut cursor = val;
        while !cursor.is_empty() {
            let (child, next) = parse_der_tlv(cursor, depth + 1)?;
            children.push(child);
            cursor = next;
        }
    }
    Ok((
        DerNode {
            tag,
            value: val,
            raw,
            children,
        },
        rest,
    ))
}

fn parse_der_exact(input: &[u8]) -> Result<DerNode<'_>, String> {
    let (node, rest) = parse_der_tlv(input, 0)?;
    if !rest.is_empty() {
        return Err("trailing bytes after DER structure".to_owned());
    }
    Ok(node)
}

fn check_legacy_oid(oid: &[u8]) -> Result<(), String> {
    if oid == OID_RSA_ENCRYPTION || oid == OID_SHA1_RSA || oid == OID_SHA1 || oid == OID_MD5 || oid == OID_3DES_CBC {
        return Err("UnsupportedLegacyAlgorithm: legacy RSA/SHA-1/MD5/3DES S/MIME algorithm rejected without downgrade".to_owned());
    }
    Ok(())
}

#[allow(dead_code)]
fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\r\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("-----END {label}-----\r\n"));
    out
}

fn pem_decode(pem: &str, expected_label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| format!("missing PEM header `{begin}`"))?;
    let after = &pem[start + begin.len()..];
    let stop = after
        .find(&end)
        .ok_or_else(|| format!("missing PEM footer `{end}`"))?;
    let b64: String = after[..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    B64.decode(b64.as_bytes())
        .map_err(|e| format!("invalid PEM base64: {e}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn extract_cn_from_rdn(name_node: &DerNode<'_>) -> Option<String> {
    // OID 2.5.4.3 = [0x55, 0x04, 0x03]
    for set_node in &name_node.children {
        for atv in &set_node.children {
            if atv.children.len() >= 2
                && atv.children[0].tag == 0x06
                && atv.children[0].value == [0x55, 0x04, 0x03]
            {
                return String::from_utf8(atv.children[1].value.to_vec()).ok();
            }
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

fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u8, d as u8)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<i64, String> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err("invalid ASN.1 time digits".to_owned());
    }
    let mut v = 0i64;
    for &b in bytes {
        v = v * 10 + i64::from(b - b'0');
    }
    Ok(v)
}

/// Parses RFC 5280 `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`) in UTC (`Z`) to epoch ms.
fn parse_asn1_time_ms(node: &DerNode<'_>) -> Result<i64, String> {
    let b = node.value;
    let (year, rest) = match node.tag {
        0x17 => {
            if b.len() != 13 || b[12] != b'Z' {
                return Err("malformed X.509 UTCTime".to_owned());
            }
            let yy = parse_ascii_digits(&b[0..2])?;
            let full = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (full, &b[2..12])
        }
        0x18 => {
            if b.len() != 15 || b[14] != b'Z' {
                return Err("malformed X.509 GeneralizedTime".to_owned());
            }
            let yyyy = parse_ascii_digits(&b[0..4])?;
            (yyyy, &b[4..14])
        }
        other => return Err(format!("unexpected ASN.1 time tag 0x{other:02x}")),
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err("out-of-range X.509 validity timestamp".to_owned());
    }
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(hour * 3600 + minute * 60 + second))
        .ok_or_else(|| "X.509 timestamp overflow".to_owned())?;
    secs.checked_mul(1000)
        .ok_or_else(|| "X.509 timestamp ms overflow".to_owned())
}

/// Generates a modern S/MIME 4.0 identity (X.509 v3 Ed25519 certificate + X25519 encryption key).
pub fn generate_smime_identity(
    email: &str,
    common_name: &str,
    now_ms: i64,
) -> Result<GeneratedSmimeIdentity, String> {
    let clean_email = email.trim().to_ascii_lowercase();
    if !clean_email.contains('@') {
        return Err("S/MIME identity requires a valid email address".to_owned());
    }
    let clean_cn = if common_name.trim().is_empty() {
        clean_email.clone()
    } else {
        common_name.trim().to_owned()
    };

    let mut x25519_priv = [0u8; 32];
    getrandom::fill(&mut x25519_priv).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let x25519_pub = x25519_public(&x25519_priv);

    let key_pair = RcgenKeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| format!("Ed25519 certificate key generation failed: {e}"))?;
    let ed25519_pkcs8 = Zeroizing::new(key_pair.serialize_der());

    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("X.509 params init failed: {e}"))?;
    let start_day = (now_ms.div_euclid(86_400_000) - 1).max(0);
    let end_day = now_ms.div_euclid(86_400_000) + 365;
    let (sy, sm, sd) = civil_from_days(start_day);
    let (ey, em, ed) = civil_from_days(end_day);
    params.not_before = rcgen::date_time_ymd(sy, sm, sd);
    params.not_after = rcgen::date_time_ymd(ey, em, ed);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, clean_cn);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::Rfc822Name(
        clean_email
            .clone()
            .try_into()
            .map_err(|e| format!("invalid SAN email: {e}"))?,
    )];
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
        KeyUsagePurpose::KeyAgreement,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            OID_TMAIL_X25519_EXT_U64,
            x25519_pub.to_vec(),
        ));

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("X.509 self-sign failed: {e}"))?;
    let cert_pem = cert.pem();
    let parsed = parse_x509_cert_pem(&cert_pem, now_ms)?;
    let fp = parsed.fingerprint_sha256.clone();

    Ok(GeneratedSmimeIdentity {
        parsed,
        cert_pem: cert_pem.clone(),
        secret: SmimeSecretKeyBundle {
            fingerprint_sha256: fp,
            email: clean_email,
            ed25519_pkcs8: ed25519_pkcs8.to_vec(),
            x25519_priv,
            cert_pem,
        },
    })
}

/// Parses an X.509 v3 PEM certificate, enforces modern algorithms, real validity window,
/// and cryptographic signature verification (self-signed only unless CA anchors are supplied).
pub fn parse_x509_cert_pem(pem: &str, now_ms: i64) -> Result<ParsedSmimeCert, String> {
    parse_x509_cert_pem_with_issuers(pem, &[], now_ms)
}

/// Parses and validates an X.509 v3 PEM certificate against optional trusted CA issuers.
pub fn parse_x509_cert_pem_with_issuers(
    pem: &str,
    trusted_issuers_pem: &[String],
    now_ms: i64,
) -> Result<ParsedSmimeCert, String> {
    Ok(parse_x509_cert_pem_inner(pem, trusted_issuers_pem, now_ms, 0)?.cert)
}

fn parse_x509_cert_pem_inner(
    pem: &str,
    trusted_issuers_pem: &[String],
    now_ms: i64,
    depth: usize,
) -> Result<ParsedSmimeCertExt, String> {
    if depth > 4 {
        return Err("X.509 certificate chain depth exceeded limit".to_owned());
    }
    let cert_der = pem_decode(pem, "CERTIFICATE")?;
    let root = parse_der_exact(&cert_der)?;
    if root.tag != 0x30 || root.children.len() < 3 {
        return Err("invalid X.509 Certificate SEQUENCE".to_owned());
    }
    let tbs = &root.children[0];
    let outer_sig_alg = &root.children[1];
    let sig_bits = &root.children[2];
    let outer_alg_oid = outer_sig_alg
        .children
        .first()
        .filter(|n| n.tag == 0x06)
        .ok_or_else(|| "missing X.509 signatureAlgorithm OID".to_owned())?
        .value;
    check_legacy_oid(outer_alg_oid)?;
    if sig_bits.tag != 0x03 || sig_bits.value.len() < 2 || sig_bits.value[0] != 0 {
        return Err("invalid X.509 signature BIT STRING".to_owned());
    }
    let sig_bytes = &sig_bits.value[1..];

    let mut idx = 0usize;
    if tbs.children.get(idx).is_some_and(|n| n.tag == 0xA0) {
        idx += 1; // optional version [0]
    }
    let serial_hex = tbs
        .children
        .get(idx)
        .ok_or_else(|| "missing X.509 serialNumber".to_owned())
        .map(|n| bytes_to_hex(n.value))?;
    idx += 1; // serial
    let tbs_sig_alg = tbs
        .children
        .get(idx)
        .ok_or_else(|| "missing X.509 TBS signature algorithm".to_owned())?;
    let tbs_alg_oid = tbs_sig_alg
        .children
        .first()
        .filter(|n| n.tag == 0x06)
        .ok_or_else(|| "missing X.509 TBS signature OID".to_owned())?
        .value;
    check_legacy_oid(tbs_alg_oid)?;
    if tbs_alg_oid != outer_alg_oid {
        return Err("X.509 TBS signature algorithm does not match outer signatureAlgorithm".to_owned());
    }
    idx += 1; // signature alg
    let issuer_node = tbs
        .children
        .get(idx)
        .ok_or_else(|| "missing X.509 issuer".to_owned())?;
    let issuer_cn = extract_cn_from_rdn(issuer_node).unwrap_or_else(|| "Unknown Issuer".to_owned());
    idx += 1; // issuer
    let validity_node = tbs
        .children
        .get(idx)
        .filter(|n| n.tag == 0x30 && n.children.len() >= 2)
        .ok_or_else(|| "missing or malformed X.509 Validity SEQUENCE".to_owned())?;
    let not_before_ms = parse_asn1_time_ms(&validity_node.children[0])?;
    let not_after_ms = parse_asn1_time_ms(&validity_node.children[1])?;
    if not_before_ms > not_after_ms {
        return Err("invalid X.509 validity range (notBefore > notAfter)".to_owned());
    }
    if now_ms < not_before_ms {
        return Err("X.509 certificate is not yet valid".to_owned());
    }
    if now_ms > not_after_ms {
        return Err("X.509 certificate has expired".to_owned());
    }
    idx += 1; // validity
    let subject_node = tbs
        .children
        .get(idx)
        .ok_or_else(|| "missing X.509 subject".to_owned())?;
    let subject_cn =
        extract_cn_from_rdn(subject_node).unwrap_or_else(|| "Unknown Subject".to_owned());
    idx += 1; // subject

    let mut ed25519_pub = None;
    let mut algorithm = "X.509".to_owned();
    if let Some(spki) = tbs.children.get(idx) {
        if let Some(alg_seq) = spki.children.first() {
            if let Some(oid) = alg_seq.children.first() {
                check_legacy_oid(oid.value)?;
                if oid.value == OID_ED25519 {
                    algorithm = "Ed25519 + X25519 (S/MIME 4.0)".to_owned();
                    if let Some(bit_str) = spki.children.get(1) {
                        if bit_str.value.len() == 33 && bit_str.value[0] == 0 {
                            let mut key = [0u8; 32];
                            key.copy_from_slice(&bit_str.value[1..33]);
                            ed25519_pub = Some(key);
                        }
                    }
                }
            }
        }
    }

    let mut san_email = None;
    let mut x25519_pub = None;
    let mut is_ca = false;
    // Scan extensions [3]
    for child in &tbs.children {
        if child.tag == 0xA3 {
            if let Some(ext_seq) = child.children.first() {
                for ext in &ext_seq.children {
                    if ext.children.len() >= 2 && ext.children[0].tag == 0x06 {
                        let oid = ext.children[0].value;
                        let oct_node = ext.children.last().expect("len >= 2");
                        // SAN OID 2.5.29.17 = [0x55, 0x1D, 0x11]
                        if oid == [0x55, 0x1D, 0x11] {
                            if let Ok(san_seq) = parse_der_exact(oct_node.value) {
                                for gn in &san_seq.children {
                                    // rfc822Name [1] primitive = 0x81
                                    if gn.tag == 0x81 {
                                        if let Ok(s) = String::from_utf8(gn.value.to_vec()) {
                                            san_email = Some(s.to_ascii_lowercase());
                                        }
                                    }
                                }
                            }
                        // BasicConstraints OID 2.5.29.19 = [0x55, 0x1D, 0x13]
                        } else if oid == [0x55, 0x1D, 0x13] {
                            if let Ok(bc_seq) = parse_der_exact(oct_node.value) {
                                if let Some(b_node) = bc_seq.children.first() {
                                    if b_node.tag == 0x01 && !b_node.value.is_empty() && b_node.value[0] != 0 {
                                        is_ca = true;
                                    }
                                }
                            }
                        } else if oid == OID_TMAIL_X25519_EXT_DER && oct_node.value.len() == 32 {
                            let mut k = [0u8; 32];
                            k.copy_from_slice(oct_node.value);
                            x25519_pub = Some(k);
                        }
                    }
                }
            }
        }
    }

    // Verify cryptographic signature over exact raw TBSCertificate DER bytes.
    if outer_alg_oid != OID_ED25519 {
        return Err("UnsupportedLegacyAlgorithm: only Ed25519 X.509 certificate signatures are supported".to_owned());
    }
    if issuer_node.raw == subject_node.raw {
        let Some(pk_bytes) = ed25519_pub else {
            return Err("self-signed X.509 certificate lacks Ed25519 public key".to_owned());
        };
        UnparsedPublicKey::new(&ED25519, &pk_bytes)
            .verify(tbs.raw, sig_bytes)
            .map_err(|_| "X.509 self-signature verification failed (tampered TBSCertificate)".to_owned())?;
    } else {
        let mut verified_by_ca = false;
        for issuer_pem in trusted_issuers_pem {
            let Ok(ca) = parse_x509_cert_pem_inner(issuer_pem, trusted_issuers_pem, now_ms, depth + 1) else {
                continue;
            };
            if !ca.is_ca || ca.subject_raw != issuer_node.raw {
                continue;
            }
            if let Some(ca_pk) = ca.cert.ed25519_pub {
                if UnparsedPublicKey::new(&ED25519, &ca_pk)
                    .verify(tbs.raw, sig_bytes)
                    .is_ok()
                {
                    verified_by_ca = true;
                    break;
                }
            }
        }
        if !verified_by_ca {
            return Err(
                "X.509 certificate is not self-signed and failed verification against trusted CA anchors"
                    .to_owned(),
            );
        }
    }

    let email = san_email.unwrap_or_else(|| subject_cn.to_ascii_lowercase());
    let fingerprint_sha256 = sha256_hex(&cert_der);
    let subject_raw = subject_node.raw.to_vec();
    Ok(ParsedSmimeCertExt {
        cert: ParsedSmimeCert {
            email,
            subject_cn,
            issuer_cn,
            serial_hex,
            fingerprint_sha256,
            algorithm,
            ed25519_pub,
            x25519_pub,
            not_before_ms,
            not_after_ms,
            cert_der,
        },
        subject_raw,
        is_ca,
    })
}

fn build_cms_signed_data(
    sender_secret: &SmimeSecretKeyBundle,
    inner_eml: &[u8],
) -> Result<Vec<u8>, String> {
    let ed_pair = Ed25519KeyPair::from_pkcs8(&sender_secret.ed25519_pkcs8)
        .map_err(|e| format!("invalid S/MIME Ed25519 private key: {e}"))?;
    let sig = ed_pair.sign(inner_eml);
    let fp_bytes = sender_secret.fingerprint_sha256.as_bytes();

    let signer_info = der_sequence(&[
        der_int_u64(3),
        der_context(0, false, fp_bytes),
        der_sequence(&[der_oid(OID_SHA256)]),
        der_sequence(&[der_oid(OID_ED25519)]),
        der_octet(sig.as_ref()),
    ]);
    let encap_content = der_sequence(&[
        der_oid(OID_CMS_DATA),
        der_context(0, true, &der_octet(inner_eml)),
    ]);
    let signed_data = der_sequence(&[
        der_int_u64(3),
        der_set(&[der_sequence(&[der_oid(OID_SHA256)])]),
        encap_content,
        der_set(&[signer_info]),
    ]);
    Ok(der_sequence(&[
        der_oid(OID_CMS_SIGNED_DATA),
        der_context(0, true, &signed_data),
    ]))
}

fn build_cms_auth_enveloped(
    recipient_cert: &ParsedSmimeCert,
    signed_cms_der: &[u8],
) -> Result<Vec<u8>, String> {
    let rcpt_x25519 = recipient_cert.x25519_pub.ok_or_else(|| {
        "Recipient X.509 certificate lacks an S/MIME 4.0 X25519 encryption key".to_owned()
    })?;
    let mut eph_priv = [0u8; 32];
    getrandom::fill(&mut eph_priv).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let eph_pub = x25519_public(&eph_priv);
    let shared = x25519_checked(&eph_priv, &rcpt_x25519)?;
    eph_priv.zeroize();

    let hk = Hkdf::<Sha256>::new(Some(b"tmail-smime4-cms-v1"), shared.as_ref());
    let mut cek = Zeroizing::new([0u8; 32]);
    hk.expand(recipient_cert.fingerprint_sha256.as_bytes(), cek.as_mut())
        .map_err(|e| format!("CMS HKDF expand failed: {e}"))?;

    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("CSPRNG nonce failed: {e}"))?;
    let cipher = ChaCha20Poly1305::new_from_slice(cek.as_ref())
        .map_err(|e| format!("CMS ChaCha20Poly1305 init failed: {e}"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: signed_cms_der,
                aad: recipient_cert.fingerprint_sha256.as_bytes(),
            },
        )
        .map_err(|e| format!("CMS AuthEnvelopedData encrypt failed: {e}"))?;

    let recipient_info = der_sequence(&[
        der_int_u64(0),
        der_octet(recipient_cert.fingerprint_sha256.as_bytes()),
        der_sequence(&[der_oid(OID_X25519)]),
        der_octet(&eph_pub),
    ]);
    let enc_content_info = der_sequence(&[
        der_oid(OID_CMS_DATA),
        der_sequence(&[der_oid(OID_CHACHA20_POLY1305), der_octet(&nonce_bytes)]),
        der_context(0, false, &ct),
    ]);
    let auth_env = der_sequence(&[
        der_int_u64(0),
        der_set(&[recipient_info]),
        enc_content_info,
    ]);
    Ok(der_sequence(&[
        der_oid(OID_CMS_AUTH_ENVELOPED_DATA),
        der_context(0, true, &auth_env),
    ]))
}

/// Signs and encrypts an email into S/MIME 4.0 `application/pkcs7-mime` (`smime.p7m`) with RFC 9788 inner headers.
pub fn sign_and_encrypt_smime(
    sender_secret: &SmimeSecretKeyBundle,
    recipient_cert_pem: &str,
    inner: &ProtectedEmailInput,
    now_ms: i64,
) -> Result<String, String> {
    let rcpt_cert = parse_x509_cert_pem(recipient_cert_pem, now_ms)?;
    let inner_eml = build_rfc9788_inner_mime(inner);
    let signed_der = build_cms_signed_data(sender_secret, &inner_eml)?;
    let env_der = build_cms_auth_enveloped(&rcpt_cert, &signed_der)?;
    let b64 = B64.encode(&env_der);
    let mut wrapped = String::with_capacity(b64.len() + 512);
    wrapped.push_str(&format!(
        "From: {}\r\nTo: {}\r\nSubject: ...\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\n",
        sanitize_hdr(&inner.from),
        sanitize_hdr(&inner.to),
        sanitize_hdr(&inner.date_rfc2822),
    ));
    for chunk in b64.as_bytes().chunks(76) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            wrapped.push_str(line);
            wrapped.push_str("\r\n");
        }
    }
    Ok(wrapped)
}

fn extract_smime_der_from_eml(raw_eml: &[u8]) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(raw_eml);
    let body = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map(|(_, b)| b)
        .unwrap_or(text.as_ref());
    if body.contains("-----BEGIN PKCS7-----") {
        return pem_decode(body, "PKCS7");
    }
    if body.contains("-----BEGIN CMS-----") {
        return pem_decode(body, "CMS");
    }
    let b64: String = body
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    B64.decode(b64.as_bytes())
        .map_err(|e| format!("failed to decode S/MIME base64 payload: {e}"))
}

/// Decrypts S/MIME 4.0 CMS `AuthEnvelopedData` + verifies `SignedData` + runs RFC 9788 & attachment rescan.
pub fn decrypt_and_verify_smime_with_rescan(
    recipient_secret: &SmimeSecretKeyBundle,
    trusted_certs_pem: &[String],
    raw_eml: &[u8],
    scanner_cfg: &ScannerConfig,
    now_ms: i64,
) -> Result<DecryptedMailReport, String> {
    let raw_str = String::from_utf8_lossy(raw_eml);
    let outer_subject = extract_header_value(&raw_str, "Subject");
    let outer_from_values = extract_all_header_values(&raw_str, "From");
    let outer_from = outer_from_values.first().cloned();
    let cms_der = extract_smime_der_from_eml(raw_eml)?;
    let ci = parse_der_exact(&cms_der)?;
    if ci.tag != 0x30 || ci.children.len() < 2 || ci.children[0].tag != 0x06 {
        return Err("invalid CMS ContentInfo".to_owned());
    }
    check_legacy_oid(ci.children[0].value)?;
    if ci.children[0].value != OID_CMS_AUTH_ENVELOPED_DATA {
        return Err("UnsupportedLegacyAlgorithm: only CMS AuthEnvelopedData (RFC 5083/8103) is supported".to_owned());
    }
    let auth_env = ci.children[1]
        .children
        .first()
        .ok_or_else(|| "missing AuthEnvelopedData body".to_owned())?;
    let rcpt_set = auth_env
        .children
        .get(1)
        .ok_or_else(|| "missing CMS RecipientInfos".to_owned())?;
    let rcpt = rcpt_set
        .children
        .first()
        .ok_or_else(|| "empty CMS RecipientInfos".to_owned())?;
    let rcpt_fp = std::str::from_utf8(rcpt.children.get(1).map(|n| n.value).unwrap_or(&[]))
        .map_err(|_| "invalid CMS recipient fingerprint".to_owned())?;
    if rcpt_fp != recipient_secret.fingerprint_sha256 {
        return Err("S/MIME message is not encrypted for this certificate".to_owned());
    }
    let eph_pub_slice = rcpt.children.get(3).map(|n| n.value).unwrap_or(&[]);
    if eph_pub_slice.len() != 32 {
        return Err("invalid ephemeral X25519 key in CMS RecipientInfo".to_owned());
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(eph_pub_slice);

    let enc_info = auth_env
        .children
        .get(2)
        .ok_or_else(|| "missing CMS EncryptedContentInfo".to_owned())?;
    let alg_seq = enc_info
        .children
        .get(1)
        .ok_or_else(|| "missing CMS content encryption algorithm".to_owned())?;
    if let Some(oid) = alg_seq.children.first() {
        check_legacy_oid(oid.value)?;
        if oid.value != OID_CHACHA20_POLY1305 {
            return Err("UnsupportedLegacyAlgorithm: unsupported CMS content cipher".to_owned());
        }
    }
    let nonce_bytes = alg_seq.children.get(1).map(|n| n.value).unwrap_or(&[]);
    if nonce_bytes.len() != 12 {
        return Err("invalid CMS ChaCha20-Poly1305 nonce".to_owned());
    }
    let ct = enc_info.children.get(2).map(|n| n.value).unwrap_or(&[]);

    let shared = x25519_checked(&recipient_secret.x25519_priv, &eph_pub)?;
    let hk = Hkdf::<Sha256>::new(Some(b"tmail-smime4-cms-v1"), shared.as_ref());
    let mut cek = Zeroizing::new([0u8; 32]);
    hk.expand(recipient_secret.fingerprint_sha256.as_bytes(), cek.as_mut())
        .map_err(|e| format!("CMS HKDF expand failed: {e}"))?;
    let cipher = ChaCha20Poly1305::new_from_slice(cek.as_ref())
        .map_err(|e| format!("CMS cipher init failed: {e}"))?;
    let signed_der = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ct,
                aad: recipient_secret.fingerprint_sha256.as_bytes(),
            },
        )
        .map_err(|_| "S/MIME AEAD decryption/authentication failed".to_owned())?;

    let signed_ci = parse_der_exact(&signed_der)?;
    if signed_ci.children.len() < 2 || signed_ci.children[0].value != OID_CMS_SIGNED_DATA {
        return Err("inner CMS is not SignedData".to_owned());
    }
    let signed_data = signed_ci.children[1]
        .children
        .first()
        .ok_or_else(|| "missing SignedData body".to_owned())?;
    let encap = signed_data
        .children
        .get(2)
        .ok_or_else(|| "missing SignedData encapContentInfo".to_owned())?;
    let inner_eml = encap
        .children
        .get(1)
        .and_then(|ctx| ctx.children.first())
        .map(|oct| oct.value.to_vec())
        .ok_or_else(|| "missing SignedData inner content".to_owned())?;

    let signer_set = signed_data
        .children
        .get(3)
        .ok_or_else(|| "missing SignedData SignerInfos".to_owned())?;
    let signature_status = if let Some(si) = signer_set.children.first() {
        let signer_fp = String::from_utf8_lossy(si.children.get(1).map(|n| n.value).unwrap_or(&[]))
            .into_owned();
        let sig_bytes = si.children.get(4).map(|n| n.value).unwrap_or(&[]);
        let mut matched: Option<Result<ParsedSmimeCert, String>> = None;
        for pem in trusted_certs_pem {
            let Ok(raw_der) = pem_decode(pem, "CERTIFICATE") else {
                continue;
            };
            if sha256_hex(&raw_der) == signer_fp {
                matched = Some(parse_x509_cert_pem_with_issuers(
                    pem,
                    trusted_certs_pem,
                    now_ms,
                ));
                break;
            }
        }
        match matched {
            None => SignatureAuditStatus::UnknownKey {
                signer_fingerprint: signer_fp,
            },
            Some(Err(reason)) => SignatureAuditStatus::Invalid { reason },
            Some(Ok(cert)) => match cert.ed25519_pub {
                Some(pub_key) => {
                    let pk = UnparsedPublicKey::new(&ED25519, &pub_key);
                    if pk.verify(&inner_eml, sig_bytes).is_ok() {
                        SignatureAuditStatus::Verified {
                            signer_email: cert.email,
                            signer_fingerprint: cert.fingerprint_sha256,
                        }
                    } else {
                        SignatureAuditStatus::Invalid {
                            reason: "CMS Ed25519 signature verification failed".to_owned(),
                        }
                    }
                }
                None => SignatureAuditStatus::Invalid {
                    reason: "Signer certificate lacks Ed25519 public key".to_owned(),
                },
            },
        }
    } else {
        SignatureAuditStatus::Unsigned
    };

    Ok(finalize_decrypted_mail_report(
        inner_eml,
        outer_subject,
        outer_from,
        &outer_from_values,
        signature_status,
        scanner_cfg,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::ProtectedAttachmentInput;
    use mail_core::ScanState;

    #[test]
    fn smime_x509_cms_roundtrip_detects_spoof_and_rescans_attachments() {
        let now = 1_765_972_000_000i64;
        let alice = generate_smime_identity("alice@smime.invalid", "Alice", now).unwrap();
        let bob = generate_smime_identity("bob@smime.invalid", "Bob", now).unwrap();

        assert_eq!(alice.parsed.email, "alice@smime.invalid");
        assert!(alice.parsed.x25519_pub.is_some());
        assert!(alice.parsed.ed25519_pub.is_some());

        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let eml = sign_and_encrypt_smime(
            &alice.secret,
            &bob.cert_pem,
            &ProtectedEmailInput {
                from: "alice@smime.invalid".to_owned(),
                to: "bob@smime.invalid".to_owned(),
                subject: "S/MIME 4.0 Confidential".to_owned(),
                date_rfc2822: "Thu, 17 Dec 2026 12:00:00 +0000".to_owned(),
                body_plain: "Hello Bob via S/MIME 4.0".to_owned(),
                body_html: None,
                attachments: vec![ProtectedAttachmentInput {
                    filename: "smime-eicar.txt".to_owned(),
                    mime_type: "text/plain".to_owned(),
                    bytes: eicar.to_vec(),
                }],
            },
            now,
        )
        .unwrap();

        assert!(eml.contains("application/pkcs7-mime"));
        assert!(!eml.contains("S/MIME 4.0 Confidential"));

        let spoofed = eml.replacen("Subject: ...", "Subject: Spoofed Relay Header", 1);
        let rep = decrypt_and_verify_smime_with_rescan(
            &bob.secret,
            std::slice::from_ref(&alice.cert_pem),
            spoofed.as_bytes(),
            &ScannerConfig::default(),
            now,
        )
        .unwrap();

        assert!(matches!(
            rep.signature_status,
            SignatureAuditStatus::Verified { .. }
        ));
        assert!(rep.protected_headers.outer_header_mismatch);
        assert_eq!(
            rep.protected_headers.protected_subject.as_deref(),
            Some("S/MIME 4.0 Confidential")
        );
        assert_eq!(rep.attachments.len(), 1);
        assert_ne!(
            rep.attachments[0].scan_report.state,
            ScanState::EngineVerifiedNoDetection
        );
    }

    #[test]
    fn smime_rejects_malformed_der_and_legacy_oids() {
        assert!(parse_der_exact(&[0x30, 0x80]).is_err());
        let legacy_ci = der_sequence(&[der_oid(OID_RSA_ENCRYPTION), der_octet(b"x")]);
        let wrapped = format!(
            "Subject: test\r\nContent-Type: application/pkcs7-mime\r\n\r\n{}",
            B64.encode(&legacy_ci)
        );
        let bob = generate_smime_identity("bob@smime.invalid", "Bob", 1).unwrap();
        let err = decrypt_and_verify_smime_with_rescan(
            &bob.secret,
            &[],
            wrapped.as_bytes(),
            &ScannerConfig::default(),
            1,
        )
        .unwrap_err();
        assert!(err.contains("UnsupportedLegacyAlgorithm"));
    }

    #[test]
    fn smime_rejects_expired_tampered_untrusted_ca_spoofed_from_and_large_der() {
        let now = 1_765_972_000_000i64;
        let alice = generate_smime_identity("alice@smime.invalid", "Alice", now).unwrap();
        let bob = generate_smime_identity("bob@smime.invalid", "Bob", now).unwrap();

        // 1) Real validity enforced: expired & not-yet-valid must fail.
        assert!(parse_x509_cert_pem(&alice.cert_pem, alice.parsed.not_after_ms + 1).is_err());
        assert!(parse_x509_cert_pem(&alice.cert_pem, alice.parsed.not_before_ms - 1).is_err());

        // 2) Tampering a byte in TBSCertificate (e.g. X25519 extension pubkey) must fail self-signature check.
        let mut der = pem_decode(&alice.cert_pem, "CERTIFICATE").unwrap();
        let ext_bytes = alice.parsed.x25519_pub.unwrap();
        let ext_pos = der
            .windows(ext_bytes.len())
            .position(|w| w == ext_bytes)
            .expect("X25519 extension bytes");
        der[ext_pos] ^= 0x01;
        let tampered_pem = pem_encode("CERTIFICATE", &der);
        let sig_err = parse_x509_cert_pem(&tampered_pem, now).unwrap_err();
        assert!(sig_err.contains("signature verification failed"), "unexpected: {sig_err}");

        // 3) Non-self-signed certificate without trusted CA anchor fails closed.
        let ca_kp = RcgenKeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Test Root CA");
        ca_params.distinguished_name = ca_dn;
        let ca_issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_kp).unwrap();
        let leaf_kp = RcgenKeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, "Leaf User");
        leaf_params.distinguished_name = leaf_dn;
        let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_issuer).unwrap();
        assert!(parse_x509_cert_pem(&leaf_cert.pem(), now).is_err());
        assert!(parse_x509_cert_pem_with_issuers(&leaf_cert.pem(), &[ca_issuer.as_ref().pem()], now).is_ok());

        // 4) Trusted Alice certificate signing a spoofed From: ceo@smime.invalid -> Invalid!
        let spoof = sign_and_encrypt_smime(
            &alice.secret,
            &bob.cert_pem,
            &ProtectedEmailInput {
                from: "ceo@smime.invalid".to_owned(),
                to: "bob@smime.invalid".to_owned(),
                subject: "Urgent".to_owned(),
                date_rfc2822: "Thu, 17 Dec 2026 12:00:00 +0000".to_owned(),
                body_plain: "Transfer".to_owned(),
                body_html: None,
                attachments: Vec::new(),
            },
            now,
        )
        .unwrap();
        let rep = decrypt_and_verify_smime_with_rescan(
            &bob.secret,
            std::slice::from_ref(&alice.cert_pem),
            spoof.as_bytes(),
            &ScannerConfig::default(),
            now,
        )
        .unwrap();
        assert!(matches!(
            rep.signature_status,
            SignatureAuditStatus::Invalid { .. }
        ));

        // 5) DER length encoding >= 16 MiB uses 0x84 without truncation, and overflow length fails cleanly.
        let mut len_buf = Vec::new();
        encode_der_len(0x0102_0304, &mut len_buf);
        assert_eq!(len_buf, vec![0x84, 0x01, 0x02, 0x03, 0x04]);
        assert!(parse_der_exact(&[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(parse_der_exact(&[0x04, 0x81, 0x7F]).is_err());
    }
}
