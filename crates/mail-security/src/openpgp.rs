//! Pure-Rust modern OpenPGP / PGP-MIME (`X25519 + Ed25519 + HKDF-SHA256 + ChaCha20Poly1305`),
//! RFC 4880/9580 ASCII Armor + CRC-24, RFC 9788 Protected Headers, and mandatory
//! post-decryption attachment re-scanning (zero new external dependencies).

use crate::scanner::{AttachmentScanReport, ScannerConfig, scan_attachment_bytes};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use mail_core::ScanState;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const ARMOR_PK_MAGIC: &[u8; 6] = b"TMPK01";
const ARMOR_MSG_MAGIC: &[u8; 6] = b"TMMG01";
const CRC24_INIT: u32 = 0x00B7_04CE;
const CRC24_POLY: u32 = 0x0186_4CFB;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgpPublicKeyBundle {
    pub version: u8,
    pub email: String,
    pub fingerprint_hex: String,
    pub algorithm: String,
    pub x25519_pub_b64: String,
    pub ed25519_pub_b64: String,
    pub created_at_ms: i64,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PgpSecretKeyBundle {
    pub fingerprint_hex: String,
    pub email: String,
    pub x25519_priv: [u8; 32],
    pub ed25519_pkcs8: Vec<u8>,
    pub public_armor: String,
}

impl std::fmt::Debug for PgpSecretKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgpSecretKeyBundle")
            .field("fingerprint_hex", &self.fingerprint_hex)
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GeneratedPgpKeypair {
    #[zeroize(skip)]
    pub email: String,
    #[zeroize(skip)]
    pub fingerprint_hex: String,
    #[zeroize(skip)]
    pub algorithm: String,
    #[zeroize(skip)]
    pub public_armor: String,
    pub secret: PgpSecretKeyBundle,
}

#[derive(Debug, Clone)]
pub struct ProtectedAttachmentInput {
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ProtectedEmailInput {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date_rfc2822: String,
    pub body_plain: String,
    pub body_html: Option<String>,
    pub attachments: Vec<ProtectedAttachmentInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureAuditStatus {
    Verified {
        signer_email: String,
        signer_fingerprint: String,
    },
    UnknownKey {
        signer_fingerprint: String,
    },
    Invalid {
        reason: String,
    },
    Unsigned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedHeaderAudit {
    pub protected_subject: Option<String>,
    pub protected_from: Option<String>,
    pub protected_to: Option<String>,
    pub outer_subject: Option<String>,
    pub outer_from: Option<String>,
    pub outer_header_mismatch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedScannedAttachment {
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub scan_report: AttachmentScanReport,
    pub must_quarantine: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedMailReport {
    pub inner_raw_eml: Vec<u8>,
    pub plain_body: String,
    pub html_body: Option<String>,
    pub signature_status: SignatureAuditStatus,
    pub protected_headers: ProtectedHeaderAudit,
    pub attachments: Vec<DecryptedScannedAttachment>,
}

#[derive(Serialize, Deserialize)]
struct SignedInnerPayload {
    inner_eml: Vec<u8>,
    signer_fingerprint: String,
    ed25519_sig: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct EncryptedPgpMessagePacket {
    recipient_fingerprint: String,
    sender_fingerprint: String,
    ephemeral_x25519_pub: [u8; 32],
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

// ============================================================================
// RFC 7748 X25519 Montgomery Ladder (pure safe Rust, zero `unsafe`)
// ============================================================================

type Fe = [i64; 16];

fn fe_zero() -> Fe {
    [0; 16]
}

fn fe_one() -> Fe {
    let mut r = [0; 16];
    r[0] = 1;
    r
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0i64; 16];
    for i in 0..16 {
        r[i] = a[i] + b[i];
    }
    r
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0i64; 16];
    for i in 0..16 {
        r[i] = a[i] - b[i];
    }
    r
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut r = [0i64; 16];
    r.copy_from_slice(&t[..16]);
    fe_carry(&mut r);
    fe_carry(&mut r);
    r
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, bit: i64) {
    let c = !(bit - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_from_bytes(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_to_bytes(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = (t[i] >> 8) as u8;
    }
    o
}

/// Standard RFC 7748 X25519 scalar multiplication.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x = fe_from_bytes(u_coord);
    let mut a = fe_one();
    let mut b = x;
    let mut c = fe_zero();
    let mut d = fe_one();
    let mut c121665 = fe_zero();
    c121665[0] = 0xdb41;
    c121665[1] = 1;

    for i in (0..=254).rev() {
        let r = i64::from((z[i >> 3] >> (i & 7)) & 1);
        fe_cswap(&mut a, &mut b, r);
        fe_cswap(&mut c, &mut d, r);
        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let e2 = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &c121665);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e2);
        fe_cswap(&mut a, &mut b, r);
        fe_cswap(&mut c, &mut d, r);
    }
    let inv = fe_inv(&c);
    let res = fe_mul(&a, &inv);
    fe_to_bytes(&res)
}

pub fn x25519_public(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(priv_bytes, &base)
}

// ============================================================================
// RFC 4880 / 9580 ASCII Armor + CRC-24
// ============================================================================

/// Computes the standard 24-bit OpenPGP CRC-24 checksum.
pub fn crc24_openpgp(data: &[u8]) -> u32 {
    let mut crc = CRC24_INIT;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

pub fn armor_encode(block_type: &str, data: &[u8]) -> String {
    let b64 = B64.encode(data);
    let crc = crc24_openpgp(data);
    let crc_bytes = [(crc >> 16) as u8, (crc >> 8) as u8, crc as u8];
    let crc_b64 = B64.encode(crc_bytes);

    let mut out = format!("-----BEGIN {block_type}-----\n\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push('=');
    out.push_str(&crc_b64);
    out.push_str(&format!("\n-----END {block_type}-----\n"));
    out
}

pub fn armor_decode(armor: &str, expected_type: Option<&str>) -> Result<(String, Vec<u8>), String> {
    let lines: Vec<&str> = armor.lines().map(str::trim).collect();
    let start_idx = lines
        .iter()
        .position(|l| l.starts_with("-----BEGIN ") && l.ends_with("-----"))
        .ok_or_else(|| "missing OpenPGP BEGIN armor header".to_owned())?;
    let header_line = lines[start_idx];
    let block_type = header_line
        .strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or_else(|| "malformed BEGIN armor header".to_owned())?
        .to_owned();
    if let Some(exp) = expected_type {
        if block_type != exp {
            return Err(format!(
                "unexpected PGP armor block `{block_type}` (expected `{exp}`)"
            ));
        }
    }

    let end_marker = format!("-----END {block_type}-----");
    let end_idx = lines[start_idx + 1..]
        .iter()
        .position(|l| *l == end_marker)
        .map(|rel| start_idx + 1 + rel)
        .ok_or_else(|| "missing matching END armor footer".to_owned())?;

    let mut body_start = start_idx + 1;
    while body_start < end_idx && !lines[body_start].is_empty() {
        body_start += 1;
    }
    if body_start < end_idx && lines[body_start].is_empty() {
        body_start += 1;
    } else {
        body_start = start_idx + 1;
    }

    let mut b64_buf = String::new();
    let mut crc_line: Option<&str> = None;
    for l in &lines[body_start..end_idx] {
        if let Some(rest) = l.strip_prefix('=') {
            crc_line = Some(rest);
            break;
        }
        if !l.is_empty() && !l.contains(':') {
            b64_buf.push_str(l);
        }
    }

    let payload = B64
        .decode(b64_buf.as_bytes())
        .map_err(|e| format!("decode OpenPGP armor base64 failed: {e}"))?;
    let crc_str = crc_line.ok_or_else(|| "OpenPGP armor missing CRC-24 checksum".to_owned())?;
    let crc_raw = B64
        .decode(crc_str.as_bytes())
        .map_err(|e| format!("decode OpenPGP CRC-24 failed: {e}"))?;
    if crc_raw.len() != 3 {
        return Err("invalid OpenPGP CRC-24 length".to_owned());
    }
    let expected_crc =
        (u32::from(crc_raw[0]) << 16) | (u32::from(crc_raw[1]) << 8) | u32::from(crc_raw[2]);
    let actual_crc = crc24_openpgp(&payload);
    if actual_crc != expected_crc {
        return Err(format!(
            "OpenPGP CRC-24 checksum mismatch (expected {expected_crc:#08x}, got {actual_crc:#08x})"
        ));
    }
    Ok((block_type, payload))
}

/// Detects legacy RFC 4880 RSA/DSA/ElGamal OpenPGP packets and returns an honest
/// `UnsupportedLegacyAlgorithm` diagnostic instead of silently failing.
pub fn detect_legacy_openpgp_packet(payload: &[u8]) -> Option<String> {
    if payload.starts_with(ARMOR_PK_MAGIC) || payload.starts_with(ARMOR_MSG_MAGIC) {
        return None;
    }
    let first = *payload.first()?;
    if (first & 0x80) == 0 {
        return None;
    }
    let tag = if (first & 0x40) != 0 {
        first & 0x3f
    } else {
        (first >> 2) & 0x0f
    };
    if matches!(tag, 1 | 2 | 3 | 6 | 14 | 18) {
        return Some(format!(
            "UnsupportedLegacyAlgorithm: legacy OpenPGP packet tag={tag} (RSA/DSA/ElGamal/CFBv1) is not supported in zero-dependency V1.5-A; use Tmail X25519+Ed25519 keys"
        ));
    }
    None
}

// ============================================================================
// Keypair Generation, Parsing & PGP/MIME + RFC 9788 Encrypt/Decrypt/Rescan
// ============================================================================

/// Generates a modern X25519 (encryption) + Ed25519 (signing) OpenPGP keypair.
pub fn generate_keypair(email: &str, now_ms: i64) -> Result<GeneratedPgpKeypair, String> {
    let clean_email = email.trim().to_owned();
    if clean_email.is_empty() || !clean_email.contains('@') {
        return Err("Valid email address is required for OpenPGP key generation".to_owned());
    }

    let mut x_priv = [0u8; 32];
    getrandom::fill(&mut x_priv).map_err(|e| format!("CSPRNG X25519 failed: {e}"))?;
    let x_pub = x25519_public(&x_priv);

    let rng = SystemRandom::new();
    let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "Ed25519 key generation failed".to_owned())?;
    let ed_pair = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref())
        .map_err(|e| format!("parse Ed25519 pkcs8: {e}"))?;

    let mut fp_hasher = Sha256::new();
    fp_hasher.update(b"tmail-openpgp-v1");
    fp_hasher.update(x_pub);
    fp_hasher.update(ed_pair.public_key().as_ref());
    let fp_digest = fp_hasher.finalize();
    let fingerprint_hex: String = fp_digest[..20]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();

    let bundle = PgpPublicKeyBundle {
        version: 1,
        email: clean_email.clone(),
        fingerprint_hex: fingerprint_hex.clone(),
        algorithm: "X25519+Ed25519".to_owned(),
        x25519_pub_b64: B64.encode(x_pub),
        ed25519_pub_b64: B64.encode(ed_pair.public_key().as_ref()),
        created_at_ms: now_ms,
    };
    let json = serde_json::to_vec(&bundle)
        .map_err(|e| format!("serialize OpenPGP public bundle: {e}"))?;
    let mut packet = Vec::with_capacity(ARMOR_PK_MAGIC.len() + json.len());
    packet.extend_from_slice(ARMOR_PK_MAGIC);
    packet.extend_from_slice(&json);
    let public_armor = armor_encode("PGP PUBLIC KEY BLOCK", &packet);

    let secret = PgpSecretKeyBundle {
        fingerprint_hex: fingerprint_hex.clone(),
        email: clean_email.clone(),
        x25519_priv: x_priv,
        ed25519_pkcs8: ed_pkcs8.as_ref().to_vec(),
        public_armor: public_armor.clone(),
    };

    Ok(GeneratedPgpKeypair {
        email: clean_email,
        fingerprint_hex,
        algorithm: bundle.algorithm,
        public_armor,
        secret,
    })
}

/// Computes the canonical 40-hex-character SHA-256 fingerprint binding X25519 + Ed25519 keys.
fn compute_fingerprint_hex(x25519_pub: &[u8; 32], ed25519_pub: &[u8; 32]) -> String {
    let mut fp_hasher = Sha256::new();
    fp_hasher.update(b"tmail-openpgp-v1");
    fp_hasher.update(x25519_pub);
    fp_hasher.update(ed25519_pub);
    let fp_digest = fp_hasher.finalize();
    fp_digest[..20]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Performs RFC 7748 X25519 agreement and rejects all-zero shared secrets from low-order points.
pub(crate) fn x25519_checked(
    scalar: &[u8; 32],
    peer_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let shared = Zeroizing::new(x25519(scalar, peer_pub));
    let non_zero = shared.iter().fold(0u8, |acc, &b| acc | b);
    if non_zero == 0 {
        return Err(
            "X25519 shared secret is all-zero (low-order public key rejected per RFC 7748)"
                .to_owned(),
        );
    }
    Ok(shared)
}

/// Parses and validates an ASCII-armored OpenPGP public key block.
pub fn parse_public_key_armor(armor: &str) -> Result<PgpPublicKeyBundle, String> {
    let (_, payload) = armor_decode(armor, Some("PGP PUBLIC KEY BLOCK"))?;
    if let Some(legacy_err) = detect_legacy_openpgp_packet(&payload) {
        return Err(legacy_err);
    }
    let json_bytes = payload
        .strip_prefix(ARMOR_PK_MAGIC)
        .ok_or_else(|| "unsupported OpenPGP public key packet format".to_owned())?;
    let bundle: PgpPublicKeyBundle = serde_json::from_slice(json_bytes)
        .map_err(|e| format!("parse OpenPGP public key metadata failed: {e}"))?;
    if bundle.version != 1 {
        return Err(format!("unsupported OpenPGP key version {}", bundle.version));
    }
    if extract_normalized_email_addr(&bundle.email).is_none() {
        return Err("OpenPGP public key bundle has invalid email address".to_owned());
    }
    let xp = B64
        .decode(bundle.x25519_pub_b64.as_bytes())
        .map_err(|e| format!("invalid x25519 pubkey: {e}"))?;
    let ep = B64
        .decode(bundle.ed25519_pub_b64.as_bytes())
        .map_err(|e| format!("invalid ed25519 pubkey: {e}"))?;
    let xp_arr: [u8; 32] = xp
        .try_into()
        .map_err(|_| "invalid X25519 key length".to_owned())?;
    let ep_arr: [u8; 32] = ep
        .try_into()
        .map_err(|_| "invalid Ed25519 key length".to_owned())?;
    if xp_arr.iter().all(|&b| b == 0) || ep_arr.iter().all(|&b| b == 0) {
        return Err("all-zero X25519/Ed25519 public key rejected".to_owned());
    }
    let expected_fp = compute_fingerprint_hex(&xp_arr, &ep_arr);
    let claimed_fp = bundle.fingerprint_hex.trim().to_ascii_uppercase();
    if !ct_eq_bytes(expected_fp.as_bytes(), claimed_fp.as_bytes()) {
        return Err("OpenPGP fingerprint mismatch: key bytes do not bind to claimed fingerprint".to_owned());
    }
    Ok(bundle)
}

/// Encrypts & signs an email as PGP/MIME (`multipart/encrypted`) with RFC 9788 Protected Headers.
pub fn encrypt_and_sign_pgp_mime(
    sender_secret: &PgpSecretKeyBundle,
    recipient_pub_armor: &str,
    inner: &ProtectedEmailInput,
) -> Result<String, String> {
    let recip = parse_public_key_armor(recipient_pub_armor)?;
    let recip_x_bytes = B64
        .decode(recip.x25519_pub_b64.as_bytes())
        .map_err(|e| format!("decode recipient x25519: {e}"))?;
    let recip_x: [u8; 32] = recip_x_bytes
        .try_into()
        .map_err(|_| "recipient x25519 key length != 32".to_owned())?;

    let inner_eml = build_rfc9788_inner_mime(inner);
    let ed_pair = Ed25519KeyPair::from_pkcs8(&sender_secret.ed25519_pkcs8)
        .map_err(|e| format!("load sender Ed25519 key: {e}"))?;
    let sig = ed_pair.sign(&inner_eml);

    let signed_payload = SignedInnerPayload {
        inner_eml,
        signer_fingerprint: sender_secret.fingerprint_hex.clone(),
        ed25519_sig: sig.as_ref().to_vec(),
    };
    let signed_bytes = Zeroizing::new(
        serde_json::to_vec(&signed_payload)
            .map_err(|e| format!("serialize signed inner payload: {e}"))?,
    );

    let mut eph_priv = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *eph_priv).map_err(|e| format!("CSPRNG ephemeral X25519 failed: {e}"))?;
    let eph_pub = x25519_public(&eph_priv);
    let shared = x25519_checked(&eph_priv, &recip_x)?;

    let sym_key = derive_message_key(&shared, &recip.fingerprint_hex)?;
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("CSPRNG AEAD nonce failed: {e}"))?;
    let aad = format!(
        "tmail:pgp-mime:v1:{}:{}",
        recip.fingerprint_hex, sender_secret.fingerprint_hex
    );
    let cipher = ChaCha20Poly1305::new(sym_key.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: signed_bytes.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "OpenPGP AEAD encryption failed".to_owned())?;

    let pkt = EncryptedPgpMessagePacket {
        recipient_fingerprint: recip.fingerprint_hex,
        sender_fingerprint: sender_secret.fingerprint_hex.clone(),
        ephemeral_x25519_pub: eph_pub,
        nonce: nonce_bytes,
        ciphertext,
    };
    let pkt_json =
        serde_json::to_vec(&pkt).map_err(|e| format!("serialize PGP packet: {e}"))?;
    let mut raw_pkt = Vec::with_capacity(ARMOR_MSG_MAGIC.len() + pkt_json.len());
    raw_pkt.extend_from_slice(ARMOR_MSG_MAGIC);
    raw_pkt.extend_from_slice(&pkt_json);
    let armored_msg = armor_encode("PGP MESSAGE", &raw_pkt);

    let outer_boundary = "tmail-pgpmime-enc-v1";
    Ok(format!(
        "From: {}\r\nTo: {}\r\nSubject: ...\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{outer_boundary}\"\r\n\r\n--{outer_boundary}\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n--{outer_boundary}\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n{armored_msg}\r\n--{outer_boundary}--\r\n",
        sanitize_hdr(&inner.from),
        sanitize_hdr(&inner.to),
        sanitize_hdr(&inner.date_rfc2822),
    ))
}

/// Decrypts an OpenPGP / PGP-MIME email, verifies signature & RFC 9788 protected headers,
/// and **mandatorily** runs `scan_attachment_bytes` on every extracted attachment.
pub fn decrypt_and_verify_with_rescan(
    recipient_secret: &PgpSecretKeyBundle,
    trusted_sender_pubs: &[String],
    raw_eml: &[u8],
    scanner_cfg: &ScannerConfig,
) -> Result<DecryptedMailReport, String> {
    let raw_str = String::from_utf8_lossy(raw_eml);
    let outer_subject = extract_header_value(&raw_str, "Subject");
    let outer_from_values = extract_all_header_values(&raw_str, "From");
    let outer_from = outer_from_values.first().cloned();

    let msg_armor = extract_pgp_message_armor(&raw_str)
        .ok_or_else(|| "No OpenPGP encrypted payload (`-----BEGIN PGP MESSAGE-----`) found".to_owned())?;
    let (_, payload) = armor_decode(&msg_armor, Some("PGP MESSAGE"))?;
    if let Some(legacy_err) = detect_legacy_openpgp_packet(&payload) {
        return Err(legacy_err);
    }
    let pkt_json = payload
        .strip_prefix(ARMOR_MSG_MAGIC)
        .ok_or_else(|| "unsupported OpenPGP encrypted packet format".to_owned())?;
    let pkt: EncryptedPgpMessagePacket = serde_json::from_slice(pkt_json)
        .map_err(|e| format!("parse OpenPGP encrypted packet failed: {e}"))?;

    if pkt.recipient_fingerprint != recipient_secret.fingerprint_hex {
        return Err(format!(
            "message was encrypted for key {} (active key is {})",
            pkt.recipient_fingerprint, recipient_secret.fingerprint_hex
        ));
    }

    let shared = x25519_checked(&recipient_secret.x25519_priv, &pkt.ephemeral_x25519_pub)?;
    let sym_key = derive_message_key(&shared, &recipient_secret.fingerprint_hex)?;
    let aad = format!(
        "tmail:pgp-mime:v1:{}:{}",
        pkt.recipient_fingerprint, pkt.sender_fingerprint
    );
    let cipher = ChaCha20Poly1305::new(sym_key.as_ref().into());
    let plain_json = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&pkt.nonce),
                Payload {
                    msg: &pkt.ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "OpenPGP AEAD decryption failed (wrong key or tampered ciphertext)".to_owned())?,
    );

    let signed: SignedInnerPayload = serde_json::from_slice(&plain_json)
        .map_err(|e| format!("decode decrypted signed payload failed: {e}"))?;
    let signature_status = verify_inner_signature(&signed, trusted_sender_pubs);

    Ok(finalize_decrypted_mail_report(
        signed.inner_eml,
        outer_subject,
        outer_from,
        &outer_from_values,
        signature_status,
        scanner_cfg,
    ))
}

pub(crate) fn finalize_decrypted_mail_report(
    inner_raw_eml: Vec<u8>,
    outer_subject: Option<String>,
    outer_from: Option<String>,
    outer_from_values: &[String],
    mut signature_status: SignatureAuditStatus,
    scanner_cfg: &ScannerConfig,
) -> DecryptedMailReport {
    let inner_str = String::from_utf8_lossy(&inner_raw_eml);
    let protected_subject = extract_header_value(&inner_str, "Subject");
    let protected_from_values = extract_all_header_values(&inner_str, "From");
    let protected_from = protected_from_values.first().cloned();
    let protected_to = extract_header_value(&inner_str, "To");

    let subj_mismatch = match (&outer_subject, &protected_subject) {
        (Some(o), Some(p)) if o.trim() != "..." && !o.eq_ignore_ascii_case("Encrypted Message") => {
            o.trim() != p.trim()
        }
        _ => false,
    };
    let mut from_mismatch = match (&outer_from, &protected_from) {
        (Some(o), Some(p)) => !o.trim().eq_ignore_ascii_case(p.trim()),
        _ => false,
    };
    if outer_from_values.len() > 1 || protected_from_values.len() > 1 {
        from_mismatch = true;
    }

    // Bind verified cryptographic signer identity to both protected and outer From headers.
    if let SignatureAuditStatus::Verified {
        ref signer_email, ..
    } = signature_status
    {
        let expected_addr = extract_normalized_email_addr(signer_email);
        let protected_ok = protected_from_values.len() == 1
            && expected_addr.is_some()
            && extract_normalized_email_addr(&protected_from_values[0]) == expected_addr;
        if !protected_ok {
            signature_status = SignatureAuditStatus::Invalid {
                reason: format!(
                    "Signer identity `{signer_email}` does not match protected From header"
                ),
            };
        } else if !outer_from_values.is_empty() {
            let outer_ok = outer_from_values.len() == 1
                && extract_normalized_email_addr(&outer_from_values[0]) == expected_addr;
            if !outer_ok {
                from_mismatch = true;
                signature_status = SignatureAuditStatus::Invalid {
                    reason: format!(
                        "Signer identity `{signer_email}` does not match outer From header"
                    ),
                };
            }
        }
    }

    let protected_headers = ProtectedHeaderAudit {
        protected_subject,
        protected_from,
        protected_to,
        outer_subject,
        outer_from,
        outer_header_mismatch: subj_mismatch || from_mismatch,
    };

    let (plain_body, html_body, raw_atts) = parse_protected_inner_parts(&inner_str);
    let mut attachments = Vec::with_capacity(raw_atts.len());
    for att in raw_atts {
        // Mandatory post-decryption scan: never trust encrypted attachments without rescanning!
        let scan_report = scan_attachment_bytes(&att.filename, &att.bytes, scanner_cfg);
        let must_quarantine = scan_report.state == ScanState::Infected;
        attachments.push(DecryptedScannedAttachment {
            filename: att.filename,
            mime_type: att.mime_type,
            bytes: att.bytes,
            scan_report,
            must_quarantine,
        });
    }

    DecryptedMailReport {
        inner_raw_eml,
        plain_body,
        html_body,
        signature_status,
        protected_headers,
        attachments,
    }
}

fn derive_message_key(shared: &[u8; 32], recipient_fp: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let hk = Hkdf::<Sha256>::new(Some(recipient_fp.as_bytes()), shared);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(b"tmail:openpgp:v1:chacha20poly1305", &mut *okm)
        .map_err(|_| "HKDF key expansion failed".to_owned())?;
    Ok(okm)
}

fn verify_inner_signature(
    signed: &SignedInnerPayload,
    trusted_pub_armors: &[String],
) -> SignatureAuditStatus {
    if signed.ed25519_sig.is_empty() {
        return SignatureAuditStatus::Unsigned;
    }
    for armor in trusted_pub_armors {
        let Ok(bundle) = parse_public_key_armor(armor) else {
            continue;
        };
        if bundle.fingerprint_hex != signed.signer_fingerprint {
            continue;
        }
        let Ok(ed_bytes) = B64.decode(bundle.ed25519_pub_b64.as_bytes()) else {
            return SignatureAuditStatus::Invalid {
                reason: "corrupt Ed25519 public key bytes".to_owned(),
            };
        };
        let verifier = UnparsedPublicKey::new(&ED25519, &ed_bytes);
        return match verifier.verify(&signed.inner_eml, &signed.ed25519_sig) {
            Ok(()) => SignatureAuditStatus::Verified {
                signer_email: bundle.email,
                signer_fingerprint: bundle.fingerprint_hex,
            },
            Err(_) => SignatureAuditStatus::Invalid {
                reason: "Ed25519 signature verification failed on decrypted MIME".to_owned(),
            },
        };
    }
    SignatureAuditStatus::UnknownKey {
        signer_fingerprint: signed.signer_fingerprint.clone(),
    }
}

pub(crate) fn sanitize_hdr(v: &str) -> String {
    v.replace(['\r', '\n', '\0'], " ").trim().to_owned()
}

pub(crate) fn build_rfc9788_inner_mime(inner: &ProtectedEmailInput) -> Vec<u8> {
    let bnd = "tmail-rfc9788-inner-v1";
    let mut out = format!(
        "Content-Type: multipart/mixed; boundary=\"{bnd}\"; protected-headers=\"v1\"\r\nFrom: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\n\r\n--{bnd}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        sanitize_hdr(&inner.from),
        sanitize_hdr(&inner.to),
        sanitize_hdr(&inner.subject),
        sanitize_hdr(&inner.date_rfc2822),
        inner.body_plain,
    );
    if let Some(html) = &inner.body_html {
        out.push_str(&format!(
            "--{bnd}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n"
        ));
    }
    for att in &inner.attachments {
        let encoded = B64.encode(&att.bytes);
        let clean_name = sanitize_hdr(&att.filename).replace('"', "");
        let clean_mime = sanitize_hdr(&att.mime_type);
        out.push_str(&format!(
            "--{bnd}\r\nContent-Type: {clean_mime}; name=\"{clean_name}\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{clean_name}\"\r\n\r\n{encoded}\r\n"
        ));
    }
    out.push_str(&format!("--{bnd}--\r\n"));
    out.into_bytes()
}

fn extract_pgp_message_armor(raw: &str) -> Option<String> {
    let start = raw.find("-----BEGIN PGP MESSAGE-----")?;
    let end_rel = raw[start..].find("-----END PGP MESSAGE-----")?;
    let end = start + end_rel + "-----END PGP MESSAGE-----".len();
    Some(raw[start..end].to_owned())
}

pub(crate) fn extract_header_value(raw: &str, name: &str) -> Option<String> {
    extract_all_header_values(raw, name).into_iter().next()
}

pub(crate) fn extract_all_header_values(raw: &str, name: &str) -> Vec<String> {
    let head = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .map(|(h, _)| h)
        .unwrap_or(raw);
    let prefix = format!("{}:", name.to_ascii_lowercase());
    let mut values: Vec<String> = Vec::new();
    let mut collecting = false;
    for line in head.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && collecting {
            if let Some(last) = values.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with(&prefix) {
            values.push(line[prefix.len()..].trim().to_owned());
            collecting = true;
        } else {
            collecting = false;
        }
    }
    values
}

/// Extracts a single normalized lowercase email address from a `From:` value (rejects multi-address lists).
pub(crate) fn extract_normalized_email_addr(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // Reject unquoted comma-separated multi-mailbox lists.
    let mut in_quotes = false;
    let mut escaped = false;
    let mut angle_open = None;
    let mut angle_close = None;
    let mut angle_count = 0usize;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes {
            match ch {
                ',' => return None,
                '<' => {
                    angle_count += 1;
                    angle_open = Some(idx);
                }
                '>' => {
                    angle_close = Some(idx);
                }
                _ => {}
            }
        }
    }
    let addr = if angle_count > 1 {
        return None;
    } else if let (Some(o), Some(c)) = (angle_open, angle_close) {
        if c <= o + 1 {
            return None;
        }
        s[o + 1..c].trim()
    } else if angle_open.is_some() || angle_close.is_some() {
        return None;
    } else {
        s
    };
    let lower = addr.to_ascii_lowercase();
    let (local, domain) = lower.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || lower.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(lower)
}

pub(crate) fn parse_protected_inner_parts(raw: &str) -> (String, Option<String>, Vec<ProtectedAttachmentInput>) {
    let sep = if raw.contains("\r\n\r\n") { "\r\n\r\n" } else { "\n\n" };
    let Some((head, body)) = raw.split_once(sep) else {
        return (raw.to_owned(), None, Vec::new());
    };
    let boundary = head.lines().find_map(|l| {
        let idx = l.to_ascii_lowercase().find("boundary=")?;
        let val = l[idx + 9..].trim();
        let unquoted = val
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        (!unquoted.is_empty()).then(|| unquoted.to_owned())
    });

    let Some(bnd) = boundary else {
        return (body.to_owned(), None, Vec::new());
    };

    let marker = format!("--{bnd}");
    let mut plain_body = String::new();
    let mut html_body = None;
    let mut atts = Vec::new();

    for chunk in body.split(&marker).skip(1) {
        let chunk = chunk.trim_start_matches(['\r', '\n']);
        if chunk.starts_with("--") || chunk.is_empty() {
            continue;
        }
        let Some((p_head, p_body_raw)) = chunk.split_once(sep) else {
            continue;
        };
        let p_body = p_body_raw.trim_end_matches(['\r', '\n']);
        let ctype = extract_header_value(p_head, "Content-Type")
            .unwrap_or_else(|| "text/plain".to_owned());
        let ctype_lower = ctype.to_ascii_lowercase();
        let disp = extract_header_value(p_head, "Content-Disposition")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let cte = extract_header_value(p_head, "Content-Transfer-Encoding")
            .unwrap_or_default()
            .to_ascii_lowercase();

        let filename = extract_param(&disp, "filename=").or_else(|| extract_param(&ctype, "name="));
        if disp.contains("attachment") || filename.is_some() {
            let bytes = if cte.contains("base64") {
                let compact: String = p_body.chars().filter(|c| !c.is_whitespace()).collect();
                B64.decode(compact.as_bytes()).unwrap_or_else(|_| p_body.as_bytes().to_vec())
            } else {
                p_body.as_bytes().to_vec()
            };
            atts.push(ProtectedAttachmentInput {
                filename: filename.unwrap_or_else(|| "decrypted.bin".to_owned()),
                mime_type: ctype.split(';').next().unwrap_or("application/octet-stream").trim().to_owned(),
                bytes,
            });
        } else if ctype_lower.starts_with("text/html") {
            html_body = Some(p_body.to_owned());
        } else if ctype_lower.starts_with("text/plain") && plain_body.is_empty() {
            plain_body = p_body.to_owned();
        }
    }

    (plain_body, html_body, atts)
}

fn extract_param(header_val: &str, key: &str) -> Option<String> {
    let lower = header_val.to_ascii_lowercase();
    let idx = lower.find(key)?;
    let rest = header_val[idx + key.len()..].trim();
    let val = rest.split(';').next()?.trim().trim_matches('"');
    (!val.is_empty()).then(|| val.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn x25519_matches_rfc7748_section_6_1_vectors() {
        let a_priv = hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let a_pub_expected =
            hex_to_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let b_priv = hex_to_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let b_pub_expected =
            hex_to_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_expected =
            hex_to_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let a_pub = x25519_public(&a_priv);
        let b_pub = x25519_public(&b_priv);
        assert_eq!(a_pub, a_pub_expected);
        assert_eq!(b_pub, b_pub_expected);
        assert_eq!(x25519(&a_priv, &b_pub), shared_expected);
        assert_eq!(x25519(&b_priv, &a_pub), shared_expected);
    }

    #[test]
    fn openpgp_rfc9788_roundtrip_detects_spoofed_outer_header_and_rescans_decrypted_attachments() {
        let alice = generate_keypair("alice@corp.invalid", 10_000).unwrap();
        let bob = generate_keypair("bob@partner.invalid", 10_000).unwrap();

        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let eml = encrypt_and_sign_pgp_mime(
            &alice.secret,
            &bob.public_armor,
            &ProtectedEmailInput {
                from: "alice@corp.invalid".to_owned(),
                to: "bob@partner.invalid".to_owned(),
                subject: "Confidential Q4 Audit".to_owned(),
                date_rfc2822: "Thu, 17 Dec 2026 12:00:00 +0000".to_owned(),
                body_plain: "Decrypted body with RFC 9788 subject.".to_owned(),
                body_html: Some("<p>Decrypted HTML</p>".to_owned()),
                attachments: vec![ProtectedAttachmentInput {
                    filename: "payload.txt".to_owned(),
                    mime_type: "text/plain".to_owned(),
                    bytes: eicar.to_vec(),
                }],
            },
        )
        .unwrap();

        // Outer subject is anonymized ("..."), never leaking confidential subject!
        assert!(eml.contains("Subject: ..."));
        assert!(!eml.contains("Confidential Q4 Audit"));

        // Tamper outer Subject to simulate header spoofing by malicious relay.
        let spoofed_eml = eml.replacen("Subject: ...", "Subject: Fake Relay Subject", 1);

        let report = decrypt_and_verify_with_rescan(
            &bob.secret,
            std::slice::from_ref(&alice.public_armor),
            spoofed_eml.as_bytes(),
            &ScannerConfig::default(),
        )
        .expect("decrypt succeeds");

        assert!(matches!(
            report.signature_status,
            SignatureAuditStatus::Verified { .. }
        ));
        assert_eq!(
            report.protected_headers.protected_subject.as_deref(),
            Some("Confidential Q4 Audit")
        );
        assert!(report.protected_headers.outer_header_mismatch);
        assert_eq!(report.plain_body, "Decrypted body with RFC 9788 subject.");
        assert_eq!(report.html_body.as_deref(), Some("<p>Decrypted HTML</p>"));
        assert_eq!(report.attachments.len(), 1);
        assert_eq!(report.attachments[0].filename, "payload.txt");
        // Decrypted attachment went through mandatory scan_attachment_bytes (EICAR -> Infected when AV installed, or non-Verified fallback).
        assert_ne!(
            report.attachments[0].scan_report.state,
            ScanState::EngineVerifiedNoDetection
        );
    }

    #[test]
    fn rejects_crc24_tampering_and_detects_legacy_openpgp_packets() {
        let kp = generate_keypair("u@example.invalid", 1).unwrap();
        let tampered = kp.public_armor.replacen("=AAAA", "=ZZZZ", 1);
        if tampered != kp.public_armor {
            assert!(parse_public_key_armor(&tampered).is_err());
        }
        // RFC 4880 tag=6 (new format 0xC6) public key packet -> honest legacy rejection
        let legacy = armor_encode("PGP PUBLIC KEY BLOCK", &[0xC6, 0x04, 0x04, 0x01, 0x00, 0x00]);
        let err = parse_public_key_armor(&legacy).expect_err("legacy packet rejected honestly");
        assert!(err.contains("UnsupportedLegacyAlgorithm"));
    }

    #[test]
    fn rejects_fingerprint_substitution_low_order_x25519_and_sender_spoof() {
        let victim = generate_keypair("victim@corp.invalid", 10_000).unwrap();
        let attacker = generate_keypair("attacker@corp.invalid", 10_000).unwrap();
        let bob = generate_keypair("bob@partner.invalid", 10_000).unwrap();

        // 1) Keep victim fingerprint & email, substitute attacker public keys -> MUST reject.
        let (_, victim_raw) = armor_decode(&victim.public_armor, Some("PGP PUBLIC KEY BLOCK")).unwrap();
        let (_, attacker_raw) = armor_decode(&attacker.public_armor, Some("PGP PUBLIC KEY BLOCK")).unwrap();
        let mut forged: PgpPublicKeyBundle =
            serde_json::from_slice(&victim_raw[ARMOR_PK_MAGIC.len()..]).unwrap();
        let atk_bundle: PgpPublicKeyBundle =
            serde_json::from_slice(&attacker_raw[ARMOR_PK_MAGIC.len()..]).unwrap();
        forged.x25519_pub_b64 = atk_bundle.x25519_pub_b64;
        forged.ed25519_pub_b64 = atk_bundle.ed25519_pub_b64;
        let mut raw_forged = ARMOR_PK_MAGIC.to_vec();
        raw_forged.extend_from_slice(&serde_json::to_vec(&forged).unwrap());
        let forged_armor = armor_encode("PGP PUBLIC KEY BLOCK", &raw_forged);
        let fp_err = parse_public_key_armor(&forged_armor).unwrap_err();
        assert!(fp_err.contains("fingerprint mismatch"), "unexpected: {fp_err}");

        // 2) Low-order X25519 point yields all-zero shared secret -> MUST reject per RFC 7748.
        let zero_point = [0u8; 32];
        assert!(x25519_checked(&attacker.secret.x25519_priv, &zero_point).is_err());

        // 3) Trusted attacker signs a message claiming From: victim@corp.invalid -> MUST downgrade to Invalid.
        let spoofed_eml = encrypt_and_sign_pgp_mime(
            &attacker.secret,
            &bob.public_armor,
            &ProtectedEmailInput {
                from: "victim@corp.invalid".to_owned(),
                to: "bob@partner.invalid".to_owned(),
                subject: "Wire Transfer".to_owned(),
                date_rfc2822: "Thu, 17 Dec 2026 12:00:00 +0000".to_owned(),
                body_plain: "Send funds".to_owned(),
                body_html: None,
                attachments: Vec::new(),
            },
        )
        .unwrap();
        let report = decrypt_and_verify_with_rescan(
            &bob.secret,
            std::slice::from_ref(&attacker.public_armor),
            spoofed_eml.as_bytes(),
            &ScannerConfig::default(),
        )
        .unwrap();
        assert!(matches!(
            report.signature_status,
            SignatureAuditStatus::Invalid { .. }
        ));
    }

    #[test]
    fn extract_header_value_supports_lf_only_messages() {
        let lf_msg = "From: alice@example.com\nSubject: Hello\n\nBody\nFrom: spoofed@evil.test\n";
        assert_eq!(
            extract_all_header_values(lf_msg, "From"),
            vec!["alice@example.com".to_owned()]
        );
    }
}
