//! `TMBK1` end-to-end encrypted, content-addressed backup repository format.
//!
//! Security properties:
//! - Independent user backup passphrase (`>= 10` chars) derives `backup_kek` via Argon2id
//!   and AEAD-wraps BOTH the vault's `master_key` (enabling cross-machine/reinstall recovery
//!   even when the original OS DPAPI/`oo7` keyring is gone) and a random per-repo `chunk_key`.
//! - Content-addressed deduplication uses `HMAC-SHA256(chunk_key, raw)` as `chunk_id`
//!   (keyed convergent hash), defeating cloud-provider plaintext confirmation attacks.
//! - Chunks (`<= 4 MiB` plaintext) are optionally deflated and sealed with ChaCha20-Poly1305
//!   binding `repo_id || chunk_id || flags` in AAD; decompression is hard-capped at `16 MiB`.

use crate::crypto::{Argon2Params, SecretKey};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use uuid::Uuid;

pub const BACKUP_FORMAT_TAG: &str = "TMBK1";
pub const CHUNK_SIZE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CHUNK_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
pub const MIN_BACKUP_PASSPHRASE_LEN: usize = 10;

const CHUNK_MAGIC: &[u8; 5] = b"TMBK1";
const FLAG_RAW: u8 = 0x00;
const FLAG_DEFLATE: u8 = 0x01;
const CHUNK_HEADER_LEN: usize = 5 + 1 + 12; // magic + flags + 96-bit nonce

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRepoHeader {
    pub format: String,
    pub repo_id: String,
    pub created_at_ms: i64,
    pub argon2: Argon2Params,
    pub salt_hex: String,
    pub wrapped_master_key_hex: String,
    pub master_key_nonce_hex: String,
    pub wrapped_chunk_key_hex: String,
    pub chunk_key_nonce_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSnapshotFileEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub file_sha256_hex: String,
    pub chunk_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSnapshotManifest {
    pub snapshot_id: String,
    pub repo_id: String,
    pub app_version: String,
    pub created_at_ms: i64,
    pub host_os: String,
    pub account_count: usize,
    pub includes_quarantine: bool,
    pub vault_uses_master_password: bool,
    pub total_plain_bytes: u64,
    pub files: Vec<BackupSnapshotFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSnapshotSummary {
    pub snapshot_id: String,
    pub storage_key: String,
    pub app_version: String,
    pub created_at_ms: i64,
    pub host_os: String,
    pub account_count: usize,
    pub file_count: usize,
    pub total_plain_bytes: u64,
    pub includes_quarantine: bool,
}

pub struct UnlockedBackupRepo {
    pub header: BackupRepoHeader,
    pub master_key: SecretKey,
    pub chunk_key: SecretKey,
}

/// Pure-Rust RFC 2104 HMAC-SHA256 over existing `sha2::Sha256` (zero extra dependencies).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_pad = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let digest = Sha256::digest(key);
        k_pad[..32].copy_from_slice(&digest);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub fn sha256_hex_bytes(data: &[u8]) -> String {
    encode_hex(&Sha256::digest(data))
}

/// Incremental SHA-256 hasher wrapper avoiding extra direct `sha2` edges in upper crates.
pub struct StreamingSha256(Sha256);

impl Default for StreamingSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha256 {
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize_hex(self) -> String {
        encode_hex(&self.0.finalize())
    }
}

/// Generates an 8-character lowercase hex random identifier via UUIDv4.
pub fn new_short_id() -> String {
    let u = Uuid::new_v4().simple().to_string();
    u[..8].to_owned()
}

pub fn compute_chunk_id(chunk_key: &SecretKey, plaintext: &[u8]) -> String {
    encode_hex(&hmac_sha256(chunk_key.as_bytes(), plaintext))
}

pub fn chunk_storage_key(chunk_id_hex: &str) -> Result<String, String> {
    if chunk_id_hex.len() < 4 || !chunk_id_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid chunk_id hex".to_owned());
    }
    Ok(format!("chunks/{}/{chunk_id_hex}.tmbk", &chunk_id_hex[..2]))
}

pub fn snapshot_storage_key(created_at_ms: i64, snapshot_id: &str) -> String {
    let safe_id: String = snapshot_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    format!("snapshots/snap_{created_at_ms}_{safe_id}.tmbk")
}

/// Validates passphrase strength and builds a new `TMBK1` repository header wrapping
/// both `master_key` and a freshly generated `chunk_key`.
pub fn init_repo_header(
    passphrase: &str,
    master_key: &SecretKey,
    params: Argon2Params,
    created_at_ms: i64,
) -> Result<(BackupRepoHeader, SecretKey), String> {
    if passphrase.chars().count() < MIN_BACKUP_PASSPHRASE_LEN {
        return Err(format!(
            "backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_LEN} characters"
        ));
    }
    let repo_id = Uuid::new_v4().to_string();
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let kek = derive_backup_kek(passphrase, &salt, params)?;
    let chunk_key = SecretKey::random()?;

    let master_aad = format!("tmail-backup-master-v1|{repo_id}");
    let (wrapped_master, master_nonce) = seal_raw(&kek, master_key.as_bytes(), master_aad.as_bytes())?;

    let chunk_aad = format!("tmail-backup-chunkkey-v1|{repo_id}");
    let (wrapped_chunk, chunk_nonce) = seal_raw(&kek, chunk_key.as_bytes(), chunk_aad.as_bytes())?;

    let header = BackupRepoHeader {
        format: BACKUP_FORMAT_TAG.to_owned(),
        repo_id,
        created_at_ms,
        argon2: params,
        salt_hex: encode_hex(&salt),
        wrapped_master_key_hex: encode_hex(&wrapped_master),
        master_key_nonce_hex: encode_hex(&master_nonce),
        wrapped_chunk_key_hex: encode_hex(&wrapped_chunk),
        chunk_key_nonce_hex: encode_hex(&chunk_nonce),
    };
    Ok((header, chunk_key))
}

/// Unlocks an existing `TMBK1` repository header using the user's backup passphrase.
pub fn unlock_repo_header(
    header: &BackupRepoHeader,
    passphrase: &str,
) -> Result<UnlockedBackupRepo, String> {
    if header.format != BACKUP_FORMAT_TAG {
        return Err(format!("unsupported backup repository format `{}`", header.format));
    }
    let salt = decode_hex(&header.salt_hex)?;
    let kek = derive_backup_kek(passphrase, &salt, header.argon2)?;

    let master_ct = decode_hex(&header.wrapped_master_key_hex)?;
    let master_nonce = decode_hex(&header.master_key_nonce_hex)?;
    let master_aad = format!("tmail-backup-master-v1|{}", header.repo_id);
    let master_bytes = open_raw(&kek, &master_nonce, &master_ct, master_aad.as_bytes())
        .map_err(|_| "invalid backup passphrase or corrupted repository header".to_owned())?;
    let master_key = SecretKey::from_slice(&master_bytes)?;

    let chunk_ct = decode_hex(&header.wrapped_chunk_key_hex)?;
    let chunk_nonce = decode_hex(&header.chunk_key_nonce_hex)?;
    let chunk_aad = format!("tmail-backup-chunkkey-v1|{}", header.repo_id);
    let chunk_bytes = open_raw(&kek, &chunk_nonce, &chunk_ct, chunk_aad.as_bytes())
        .map_err(|_| "invalid backup passphrase or corrupted chunk key".to_owned())?;
    let chunk_key = SecretKey::from_slice(&chunk_bytes)?;

    Ok(UnlockedBackupRepo {
        header: header.clone(),
        master_key,
        chunk_key,
    })
}

/// Computes keyed deduplication `chunk_id`, optionally compresses, and AEAD-seals a chunk.
pub fn encode_chunk(
    repo_id: &str,
    chunk_key: &SecretKey,
    plaintext: &[u8],
) -> Result<(String, Vec<u8>), String> {
    let chunk_id = compute_chunk_id(chunk_key, plaintext);
    let (flags, body) = maybe_deflate(plaintext);
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let aad = format!("tmail-backup-chunk-v1|{repo_id}|{chunk_id}|{flags}");
    let cipher = ChaCha20Poly1305::new(chunk_key.as_bytes().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &body,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "backup chunk encrypt failed".to_owned())?;
    let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + ct.len());
    out.extend_from_slice(CHUNK_MAGIC);
    out.push(flags);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok((chunk_id, out))
}

/// Decrypts, decompresses (with `16 MiB` bomb cap), and verifies `chunk_id` integrity.
pub fn decode_chunk(
    repo_id: &str,
    chunk_key: &SecretKey,
    expected_chunk_id: &str,
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    if frame.len() < CHUNK_HEADER_LEN || &frame[..5] != CHUNK_MAGIC {
        return Err("invalid TMBK1 chunk header".to_owned());
    }
    let flags = frame[5];
    let nonce_bytes = &frame[6..18];
    let ct = &frame[18..];
    let aad = format!("tmail-backup-chunk-v1|{repo_id}|{expected_chunk_id}|{flags}");
    let cipher = ChaCha20Poly1305::new(chunk_key.as_bytes().into());
    let pt_framed = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "backup chunk authentication failed (wrong key or tampered)".to_owned())?;
    let plain = match flags {
        FLAG_RAW => pt_framed,
        FLAG_DEFLATE => {
            let mut dec = DeflateDecoder::new(&pt_framed[..]);
            let mut limited = dec
                .by_ref()
                .take((MAX_CHUNK_DECOMPRESSED_BYTES as u64) + 1);
            let mut out = Vec::new();
            limited
                .read_to_end(&mut out)
                .map_err(|e| format!("backup chunk inflate failed: {e}"))?;
            if out.len() > MAX_CHUNK_DECOMPRESSED_BYTES {
                return Err("backup chunk exceeded 16 MiB decompression safety cap".to_owned());
            }
            out
        }
        other => return Err(format!("unsupported backup chunk flags `{other}`")),
    };
    let actual_id = compute_chunk_id(chunk_key, &plain);
    if !actual_id.eq_ignore_ascii_case(expected_chunk_id) {
        return Err("backup chunk HMAC verification mismatch".to_owned());
    }
    Ok(plain)
}

/// Seals a `BackupSnapshotManifest` into an authenticated `TMBK1` snapshot envelope.
pub fn seal_snapshot_manifest(
    repo_id: &str,
    chunk_key: &SecretKey,
    manifest: &BackupSnapshotManifest,
) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(manifest)
        .map_err(|e| format!("serialize snapshot manifest failed: {e}"))?;
    let (flags, body) = maybe_deflate(&json);
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let aad = format!("tmail-backup-snap-v1|{repo_id}|{flags}");
    let cipher = ChaCha20Poly1305::new(chunk_key.as_bytes().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &body,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "encrypt snapshot manifest failed".to_owned())?;
    let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + ct.len());
    out.extend_from_slice(CHUNK_MAGIC);
    out.push(flags);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens and authenticates an encrypted `TMBK1` snapshot manifest envelope.
pub fn open_snapshot_manifest(
    repo_id: &str,
    chunk_key: &SecretKey,
    frame: &[u8],
) -> Result<BackupSnapshotManifest, String> {
    if frame.len() < CHUNK_HEADER_LEN || &frame[..5] != CHUNK_MAGIC {
        return Err("invalid TMBK1 snapshot header".to_owned());
    }
    let flags = frame[5];
    let nonce_bytes = &frame[6..18];
    let ct = &frame[18..];
    let aad = format!("tmail-backup-snap-v1|{repo_id}|{flags}");
    let cipher = ChaCha20Poly1305::new(chunk_key.as_bytes().into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "snapshot manifest authentication failed".to_owned())?;
    let json = match flags {
        FLAG_RAW => pt,
        FLAG_DEFLATE => {
            let mut dec = DeflateDecoder::new(&pt[..]);
            let mut limited = dec
                .by_ref()
                .take((MAX_CHUNK_DECOMPRESSED_BYTES as u64) + 1);
            let mut out = Vec::new();
            limited
                .read_to_end(&mut out)
                .map_err(|e| format!("inflate snapshot manifest failed: {e}"))?;
            if out.len() > MAX_CHUNK_DECOMPRESSED_BYTES {
                return Err("snapshot manifest exceeded 16 MiB cap".to_owned());
            }
            out
        }
        other => return Err(format!("unsupported snapshot flags `{other}`")),
    };
    serde_json::from_slice(&json)
        .map_err(|e| format!("parse snapshot manifest failed: {e}"))
}

fn maybe_deflate(input: &[u8]) -> (u8, Vec<u8>) {
    if input.len() < 256 {
        return (FLAG_RAW, input.to_vec());
    }
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    if enc.write_all(input).is_ok() {
        if let Ok(compressed) = enc.finish() {
            if compressed.len().saturating_mul(105) < input.len().saturating_mul(100) {
                return (FLAG_DEFLATE, compressed);
            }
        }
    }
    (FLAG_RAW, input.to_vec())
}

fn derive_backup_kek(
    passphrase: &str,
    salt: &[u8],
    params: Argon2Params,
) -> Result<SecretKey, String> {
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| format!("invalid backup Argon2id params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| format!("Argon2id backup KDF failed: {e}"))?;
    Ok(SecretKey::from_bytes(out))
}

fn seal_raw(key: &SecretKey, plain: &[u8], aad: &[u8]) -> Result<(Vec<u8>, [u8; 12]), String> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: plain, aad },
        )
        .map_err(|_| "backup key wrap failed".to_owned())?;
    Ok((ct, nonce))
}

fn open_raw(
    key: &SecretKey,
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    if nonce.len() != 12 {
        return Err("invalid nonce length".to_owned());
    }
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "backup key unwrap failed".to_owned())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex string length".to_owned());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let pair_str = std::str::from_utf8(pair).map_err(|_| "non-utf8 hex".to_owned())?;
        let val = u8::from_str_radix(pair_str, 16).map_err(|_| "invalid hex byte".to_owned())?;
        out.push(val);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> Argon2Params {
        Argon2Params {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn tmbk1_repo_chunk_and_manifest_roundtrip_and_tamper_rejection() {
        let master = SecretKey::random().unwrap();
        let (header, chunk_key) =
            init_repo_header("strong-backup-pass!", &master, fast_params(), 1_700_000_000_000)
                .unwrap();

        assert!(init_repo_header("short", &master, fast_params(), 1).is_err());
        assert!(unlock_repo_header(&header, "wrong-passphrase!").is_err());

        let unlocked = unlock_repo_header(&header, "strong-backup-pass!").unwrap();
        assert_eq!(unlocked.master_key.as_bytes(), master.as_bytes());
        assert_eq!(unlocked.chunk_key.as_bytes(), chunk_key.as_bytes());

        // Deduplicated chunk encoding/decoding.
        let payload = b"confidential email database bytes ".repeat(200);
        let (cid1, frame1) = encode_chunk(&header.repo_id, &chunk_key, &payload).unwrap();
        let (cid2, _frame2) = encode_chunk(&header.repo_id, &chunk_key, &payload).unwrap();
        assert_eq!(cid1, cid2);
        let restored = decode_chunk(&header.repo_id, &chunk_key, &cid1, &frame1).unwrap();
        assert_eq!(restored, payload);

        // Wrong expected chunk_id fails AAD verification.
        assert!(decode_chunk(&header.repo_id, &chunk_key, &"00".repeat(32), &frame1).is_err());

        // Tampered ciphertext fails AEAD verification.
        let mut bad = frame1.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x55;
        assert!(decode_chunk(&header.repo_id, &chunk_key, &cid1, &bad).is_err());

        // Snapshot manifest roundtrip.
        let snap = BackupSnapshotManifest {
            snapshot_id: "snap01".to_owned(),
            repo_id: header.repo_id.clone(),
            app_version: "2.9.0".to_owned(),
            created_at_ms: 1_700_000_000_000,
            host_os: "linux".to_owned(),
            account_count: 2,
            includes_quarantine: false,
            vault_uses_master_password: false,
            total_plain_bytes: payload.len() as u64,
            files: vec![BackupSnapshotFileEntry {
                rel_path: "tmail.db".to_owned(),
                size_bytes: payload.len() as u64,
                file_sha256_hex: sha256_hex_bytes(&payload),
                chunk_ids: vec![cid1],
            }],
        };
        let sealed_snap = seal_snapshot_manifest(&header.repo_id, &chunk_key, &snap).unwrap();
        let opened_snap =
            open_snapshot_manifest(&header.repo_id, &chunk_key, &sealed_snap).unwrap();
        assert_eq!(opened_snap, snap);
    }

    #[test]
    fn rfc4231_hmac_sha256_test_vector() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            encode_hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
