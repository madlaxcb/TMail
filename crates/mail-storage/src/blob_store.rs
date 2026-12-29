//! Tiered encrypted blob & quarantine store eliminating small-file explosion:
//! - Small objects (`<= 256 KiB` compressed `TMBL2` frame, non-quarantine) live in
//!   per-account hashed SQLCipher 4 databases (`blobs/acct_<hash16>.db`) with
//!   `auto_vacuum = INCREMENTAL` and standard rowid table (`UNIQUE(kind, uuid)`).
//! - Large objects (`> 256 KiB` frame) live in 256-bucket two-level directories
//!   (`blobs/objects/<uuid[..2]>/<uuid>.bin`), while keeping read/delete compatibility
//!   with legacy flat files (`blobs/objects/<uuid>.bin`).
//! - Quarantine blobs stay physically isolated in `blobs/quarantine/<uuid>.bin` (never in DB).
//! - `TMBL2` adds authenticated `flags` (optional `flate2` deflate) with a hard 64 MiB
//!   decompression cap; `TMBL1` legacy frames remain transparently readable.

use crate::crypto::SecretKey;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use hkdf::Hkdf;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

const MAGIC_V1: &[u8; 5] = b"TMBL1";
const HEADER_LEN_V1: usize = 5 + 12; // MAGIC_V1 + 96-bit nonce

const MAGIC_V2: &[u8; 5] = b"TMBL2";
const HEADER_LEN_V2: usize = 5 + 1 + 12; // MAGIC_V2 + flags + 96-bit nonce
const FLAG_RAW: u8 = 0x00;
const FLAG_DEFLATE: u8 = 0x01;

/// Threshold (in encoded `TMBL2` frame bytes) below which non-quarantine objects
/// are stored inside the account's SQLCipher 4 small-blob database.
pub const SMALL_BLOB_INLINE_THRESHOLD: usize = 256 * 1024;

/// Minimum plaintext size worth attempting deflate compression on.
const MIN_COMPRESS_LEN: usize = 256;

/// Hard upper bound for decompressed blob payloads (defends against deflate bombs).
pub const MAX_BLOB_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

const BLOB_DB_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS blobs (
    kind     INTEGER NOT NULL,
    uuid     TEXT    NOT NULL,
    flags    INTEGER NOT NULL,
    byte_len INTEGER NOT NULL,
    sha256   TEXT    NOT NULL,
    data     BLOB    NOT NULL,
    UNIQUE(kind, uuid)
);
";

/// Logical storage bucket for encrypted objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlobKind {
    RawMessage,
    Attachment,
    Quarantine,
    Draft,
}

impl BlobKind {
    pub fn tag(self) -> &'static str {
        match self {
            BlobKind::RawMessage => "raw",
            BlobKind::Attachment => "att",
            BlobKind::Quarantine => "quar",
            BlobKind::Draft => "draft",
        }
    }

    pub fn tag_id(self) -> u8 {
        match self {
            BlobKind::RawMessage => 1,
            BlobKind::Attachment => 2,
            BlobKind::Quarantine => 3,
            BlobKind::Draft => 4,
        }
    }

    pub fn from_tag_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(BlobKind::RawMessage),
            2 => Some(BlobKind::Attachment),
            3 => Some(BlobKind::Quarantine),
            4 => Some(BlobKind::Draft),
            _ => None,
        }
    }

    fn subdir(self) -> &'static str {
        match self {
            BlobKind::Quarantine => "quarantine",
            BlobKind::RawMessage | BlobKind::Attachment | BlobKind::Draft => "objects",
        }
    }
}

/// Receipt returned after persisting an encrypted object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobReceipt {
    pub uuid: String,
    pub sha256_hex: String,
    pub byte_len: u64,
    pub kind: BlobKind,
}

/// Reference to a live blob owned by an account, supplied by `MailDatabase`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRefRecord {
    pub account_id: String,
    pub kind_tag: u8,
    pub uuid: String,
}

/// Disk-level summary of tiered blob storage across accounts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlobStorageStats {
    pub account_db_count: usize,
    pub account_db_bytes: u64,
    pub bucketed_file_count: usize,
    pub bucketed_file_bytes: u64,
    pub legacy_flat_file_count: usize,
    pub legacy_flat_file_bytes: u64,
    pub quarantine_file_count: usize,
    pub quarantine_file_bytes: u64,
}

/// Result of one incremental legacy-file migration step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyMigrationBatchReport {
    pub processed: usize,
    pub migrated_to_db: usize,
    pub moved_to_bucket: usize,
    pub orphans_removed: usize,
    pub failed: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub remaining_legacy_files: usize,
}

/// Result of GC + incremental vacuum on one account small-blob database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlobGcStats {
    pub orphan_rows_deleted: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

struct EncodedBlobFrame {
    uuid: String,
    kind: BlobKind,
    flags: u8,
    byte_len: u64,
    sha256_hex: String,
    frame: Vec<u8>,
}

/// Tiered encrypted object store backed by per-account SQLCipher 4 databases
/// (for small objects) and two-level bucketed `TMBL2` files (for large/quarantine objects).
pub struct EncryptedBlobStore {
    root_dir: PathBuf,
    blob_key: SecretKey,
    blob_db_key: SecretKey,
    db_handles: Mutex<HashMap<String, Connection>>,
}

impl EncryptedBlobStore {
    /// Production constructor using explicit HKDF-separated `blob_key` and `blob_db_key`.
    pub fn new_tiered(
        root_dir: &Path,
        blob_key: SecretKey,
        blob_db_key: SecretKey,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(root_dir.join("objects"))
            .map_err(|e| format!("create blob objects dir failed: {e}"))?;
        std::fs::create_dir_all(root_dir.join("quarantine"))
            .map_err(|e| format!("create blob quarantine dir failed: {e}"))?;
        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            blob_key,
            blob_db_key,
            db_handles: Mutex::new(HashMap::new()),
        })
    }

    /// Backwards-compatible constructor deriving a dedicated `blob_db_key` from `blob_key`
    /// via HKDF-SHA256 (used by tests and standalone protocol harnesses).
    pub fn new(root_dir: &Path, blob_key: SecretKey) -> Result<Self, String> {
        let blob_db_key = derive_fallback_blob_db_key(&blob_key)?;
        Self::new_tiered(root_dir, blob_key, blob_db_key)
    }

    fn account_db_hash(account_id: &str) -> String {
        let digest = Sha256::digest(account_id.as_bytes());
        let mut s = String::with_capacity(16);
        for b in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    fn account_db_path_for_hash(&self, hash16: &str) -> PathBuf {
        self.root_dir.join(format!("acct_{hash16}.db"))
    }

    pub fn account_db_path(&self, account_id: &str) -> PathBuf {
        let hash16 = Self::account_db_hash(account_id);
        self.account_db_path_for_hash(&hash16)
    }

    fn legacy_flat_object_path(&self, kind: BlobKind, uuid_str: &str) -> Result<PathBuf, String> {
        let parsed = Uuid::parse_str(uuid_str)
            .map_err(|e| format!("invalid blob uuid `{uuid_str}`: {e}"))?;
        Ok(self
            .root_dir
            .join(kind.subdir())
            .join(format!("{}.bin", parsed.hyphenated())))
    }

    fn bucketed_object_path(&self, kind: BlobKind, uuid_str: &str) -> Result<PathBuf, String> {
        let parsed = Uuid::parse_str(uuid_str)
            .map_err(|e| format!("invalid blob uuid `{uuid_str}`: {e}"))?;
        let canon = parsed.hyphenated().to_string();
        if kind == BlobKind::Quarantine {
            return Ok(self.root_dir.join("quarantine").join(format!("{canon}.bin")));
        }
        let prefix = &canon[..2];
        Ok(self
            .root_dir
            .join("objects")
            .join(prefix)
            .join(format!("{canon}.bin")))
    }

    fn open_blob_db_conn(path: &Path, blob_db_key: &SecretKey) -> Result<Connection, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create blob db dir failed: {e}"))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| format!("open blob db {} failed: {e}", path.display()))?;
        // Strict SQLCipher 4 initialization order:
        // 1) PRAGMA key FIRST, 2) cipher_compatibility = 4, 3) auto_vacuum BEFORE first table.
        let hex_key = blob_db_key.to_hex_zeroizing();
        let pragma_key =
            zeroize::Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex_key.as_str()));
        conn.execute_batch(&pragma_key)
            .map_err(|e| format!("apply SQLCipher blobdb key failed: {e}"))?;
        drop(pragma_key);
        drop(hex_key);

        conn.execute_batch(
            "PRAGMA cipher_compatibility = 4;
             PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA journal_size_limit = 16777216;
             PRAGMA secure_delete = ON;",
        )
        .map_err(|e| format!("configure SQLCipher blobdb pragmas failed: {e}"))?;

        let cipher_ver: Option<String> = conn
            .query_row("PRAGMA cipher_version;", [], |row| row.get(0))
            .optional()
            .map_err(|e| format!("query blobdb cipher_version failed: {e}"))?;
        if cipher_ver.as_deref().unwrap_or("").is_empty() {
            return Err("SQLCipher cipher_version is empty on blobdb; encryption inactive".to_owned());
        }

        conn.execute_batch(BLOB_DB_SCHEMA_SQL)
            .map_err(|e| format!("apply blobdb schema failed: {e}"))?;
        Ok(conn)
    }

    fn with_account_db<R, F>(&self, account_id: &str, create_if_missing: bool, f: F) -> Result<Option<R>, String>
    where
        F: FnOnce(&mut Connection) -> Result<R, String>,
    {
        let hash16 = Self::account_db_hash(account_id);
        let db_path = self.account_db_path_for_hash(&hash16);
        let mut handles = self.db_handles.lock().unwrap_or_else(|e| e.into_inner());
        if !handles.contains_key(&hash16) {
            if !create_if_missing && !db_path.exists() {
                return Ok(None);
            }
            let conn = Self::open_blob_db_conn(&db_path, &self.blob_db_key)?;
            handles.insert(hash16.clone(), conn);
        }
        let conn = handles
            .get_mut(&hash16)
            .expect("handle inserted above");
        Ok(Some(f(conn)?))
    }

    fn write_frame_atomic(&self, path: &Path, frame: &[u8]) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create blob bucket dir failed: {e}"))?;
        }
        let tmp = path.with_extension("bin.tmp");
        std::fs::write(&tmp, frame).map_err(|e| format!("write blob tmp failed: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename blob failed: {e}"))?;
        Ok(())
    }

    fn encode_frame(
        &self,
        account_id: &str,
        kind: BlobKind,
        uuid_str: String,
        plaintext: &[u8],
        allow_compress: bool,
    ) -> Result<EncodedBlobFrame, String> {
        let mut flags = FLAG_RAW;
        let payload_buf: Vec<u8>;
        let payload_to_encrypt: &[u8] = if allow_compress && plaintext.len() >= MIN_COMPRESS_LEN {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            if enc.write_all(plaintext).is_ok() {
                if let Ok(compressed) = enc.finish() {
                    // Accept deflate only when ratio >= 1.1x (compressed * 11 <= plaintext * 10).
                    if compressed.len().saturating_mul(11) <= plaintext.len().saturating_mul(10) {
                        flags = FLAG_DEFLATE;
                        payload_buf = compressed;
                        &payload_buf
                    } else {
                        plaintext
                    }
                } else {
                    plaintext
                }
            } else {
                plaintext
            }
        } else {
            plaintext
        };

        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|e| format!("blob nonce RNG failed: {e}"))?;

        let cipher = ChaCha20Poly1305::new_from_slice(self.blob_key.as_bytes())
            .map_err(|_| "init ChaCha20Poly1305 failed".to_owned())?;
        let aad = format!(
            "tmail-blob-v2:{account_id}:{uuid_str}:{}:f{flags:02x}",
            kind.tag()
        );
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: payload_to_encrypt,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AEAD encrypt blob failed".to_owned())?;

        let mut frame = Vec::with_capacity(HEADER_LEN_V2 + ciphertext.len());
        frame.extend_from_slice(MAGIC_V2);
        frame.push(flags);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&ciphertext);

        Ok(EncodedBlobFrame {
            uuid: uuid_str,
            kind,
            flags,
            byte_len: plaintext.len() as u64,
            sha256_hex: sha256_hex(plaintext),
            frame,
        })
    }

    fn decode_frame(
        &self,
        account_id: &str,
        kind: BlobKind,
        uuid_str: &str,
        raw: &[u8],
    ) -> Result<Vec<u8>, String> {
        let cipher = ChaCha20Poly1305::new_from_slice(self.blob_key.as_bytes())
            .map_err(|_| "init ChaCha20Poly1305 failed".to_owned())?;

        if raw.len() >= HEADER_LEN_V2 && &raw[..5] == MAGIC_V2 {
            let flags = raw[5];
            if flags != FLAG_RAW && flags != FLAG_DEFLATE {
                return Err(format!("unsupported TMBL2 flags byte: 0x{flags:02x}"));
            }
            let nonce = Nonce::from_slice(&raw[6..HEADER_LEN_V2]);
            let aad = format!(
                "tmail-blob-v2:{account_id}:{uuid_str}:{}:f{flags:02x}",
                kind.tag()
            );
            let decrypted = cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &raw[HEADER_LEN_V2..],
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| {
                    "AEAD tag verification failed (tampered blob or wrong account)".to_owned()
                })?;

            if flags == FLAG_DEFLATE {
                let decoder = DeflateDecoder::new(decrypted.as_slice());
                let mut out = Vec::new();
                decoder
                    .take((MAX_BLOB_DECOMPRESSED_BYTES + 1) as u64)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("blob deflate decompress failed: {e}"))?;
                if out.len() > MAX_BLOB_DECOMPRESSED_BYTES {
                    return Err(format!(
                        "decompressed blob exceeds {MAX_BLOB_DECOMPRESSED_BYTES} byte safety cap"
                    ));
                }
                Ok(out)
            } else {
                Ok(decrypted)
            }
        } else if raw.len() >= HEADER_LEN_V1 && &raw[..5] == MAGIC_V1 {
            let nonce = Nonce::from_slice(&raw[5..HEADER_LEN_V1]);
            let aad = format!("tmail-blob-v1:{account_id}:{uuid_str}:{}", kind.tag());
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &raw[HEADER_LEN_V1..],
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| {
                    "AEAD tag verification failed (tampered blob or wrong account)".to_owned()
                })
        } else {
            Err("corrupt or invalid encrypted blob header".to_owned())
        }
    }

    pub fn put_blob(
        &self,
        account_id: &str,
        kind: BlobKind,
        plaintext: &[u8],
    ) -> Result<BlobReceipt, String> {
        let uuid_str = Uuid::new_v4().hyphenated().to_string();
        let allow_compress = kind != BlobKind::Quarantine;
        let encoded = self.encode_frame(account_id, kind, uuid_str, plaintext, allow_compress)?;

        if kind != BlobKind::Quarantine && encoded.frame.len() <= SMALL_BLOB_INLINE_THRESHOLD {
            self.with_account_db(account_id, true, |conn| {
                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| format!("begin blobdb put tx failed: {e}"))?;
                tx.execute(
                    "INSERT INTO blobs (kind, uuid, flags, byte_len, sha256, data)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(kind, uuid) DO UPDATE SET
                        flags = excluded.flags,
                        byte_len = excluded.byte_len,
                        sha256 = excluded.sha256,
                        data = excluded.data",
                    params![
                        encoded.kind.tag_id() as i64,
                        &encoded.uuid,
                        encoded.flags as i64,
                        encoded.byte_len as i64,
                        &encoded.sha256_hex,
                        &encoded.frame,
                    ],
                )
                .map_err(|e| format!("insert blobdb row failed: {e}"))?;
                tx.commit()
                    .map_err(|e| format!("commit blobdb put tx failed: {e}"))?;
                Ok(())
            })?;
        } else {
            let path = self.bucketed_object_path(kind, &encoded.uuid)?;
            self.write_frame_atomic(&path, &encoded.frame)?;
        }

        Ok(BlobReceipt {
            uuid: encoded.uuid,
            sha256_hex: encoded.sha256_hex,
            byte_len: encoded.byte_len,
            kind: encoded.kind,
        })
    }

    /// Writes a batch of blobs for one account using a single SQLCipher transaction for all
    /// small objects, greatly accelerating bulk Thunderbird/MBOX/EML imports.
    pub fn put_blobs_batch(
        &self,
        account_id: &str,
        items: &[(BlobKind, &[u8])],
    ) -> Result<Vec<BlobReceipt>, String> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut receipts = Vec::with_capacity(items.len());
        let mut db_rows: Vec<EncodedBlobFrame> = Vec::new();
        for &(kind, plaintext) in items {
            let uuid_str = Uuid::new_v4().hyphenated().to_string();
            let allow_compress = kind != BlobKind::Quarantine;
            let encoded =
                self.encode_frame(account_id, kind, uuid_str, plaintext, allow_compress)?;
            receipts.push(BlobReceipt {
                uuid: encoded.uuid.clone(),
                sha256_hex: encoded.sha256_hex.clone(),
                byte_len: encoded.byte_len,
                kind: encoded.kind,
            });
            if kind != BlobKind::Quarantine && encoded.frame.len() <= SMALL_BLOB_INLINE_THRESHOLD {
                db_rows.push(encoded);
            } else {
                let path = self.bucketed_object_path(kind, &encoded.uuid)?;
                self.write_frame_atomic(&path, &encoded.frame)?;
            }
        }
        if !db_rows.is_empty() {
            self.with_account_db(account_id, true, |conn| {
                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| format!("begin blobdb batch tx failed: {e}"))?;
                {
                    let mut stmt = tx
                        .prepare(
                            "INSERT INTO blobs (kind, uuid, flags, byte_len, sha256, data)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                             ON CONFLICT(kind, uuid) DO UPDATE SET
                                flags = excluded.flags,
                                byte_len = excluded.byte_len,
                                sha256 = excluded.sha256,
                                data = excluded.data",
                        )
                        .map_err(|e| format!("prepare blobdb batch insert failed: {e}"))?;
                    for row in &db_rows {
                        stmt.execute(params![
                            row.kind.tag_id() as i64,
                            &row.uuid,
                            row.flags as i64,
                            row.byte_len as i64,
                            &row.sha256_hex,
                            &row.frame,
                        ])
                        .map_err(|e| format!("execute blobdb batch insert failed: {e}"))?;
                    }
                }
                tx.commit()
                    .map_err(|e| format!("commit blobdb batch tx failed: {e}"))?;
                Ok(())
            })?;
        }
        Ok(receipts)
    }

    pub fn get_blob(
        &self,
        account_id: &str,
        kind: BlobKind,
        uuid_str: &str,
        expected_sha256: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let parsed = Uuid::parse_str(uuid_str)
            .map_err(|e| format!("invalid blob uuid `{uuid_str}`: {e}"))?;
        let canon = parsed.hyphenated().to_string();

        // 1) Check account SQLCipher small-blob DB first (never for Quarantine).
        let mut raw_frame: Option<Vec<u8>> = None;
        if kind != BlobKind::Quarantine {
            let db_hit = self.with_account_db(account_id, false, |conn| {
                conn.query_row(
                    "SELECT data FROM blobs WHERE kind = ?1 AND uuid = ?2",
                    params![kind.tag_id() as i64, &canon],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(|e| format!("query blobdb failed: {e}"))
            })?;
            raw_frame = db_hit.flatten();
        }

        // 2) Fall back to two-level bucketed file, then legacy flat file.
        let raw = if let Some(frame) = raw_frame {
            frame
        } else {
            let bucketed = self.bucketed_object_path(kind, &canon)?;
            if bucketed.exists() {
                std::fs::read(&bucketed)
                    .map_err(|e| format!("read encrypted blob {} failed: {e}", bucketed.display()))?
            } else {
                let legacy = self.legacy_flat_object_path(kind, &canon)?;
                std::fs::read(&legacy)
                    .map_err(|e| format!("read encrypted blob {} failed: {e}", legacy.display()))?
            }
        };

        let plain = self.decode_frame(account_id, kind, &canon, &raw)?;
        if let Some(expected) = expected_sha256 {
            let actual = sha256_hex(&plain);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(format!(
                    "blob SHA-256 mismatch: expected {expected}, got {actual}"
                ));
            }
        }
        Ok(plain)
    }

    /// Idempotently deletes a blob across the account small-blob DB, bucketed path,
    /// and legacy flat path. Pass `account_id = None` only for `Quarantine` (or when
    /// the owning account DB has already been deleted).
    pub fn delete_blob(
        &self,
        account_id: Option<&str>,
        kind: BlobKind,
        uuid_str: &str,
    ) -> Result<(), String> {
        let parsed = Uuid::parse_str(uuid_str)
            .map_err(|e| format!("invalid blob uuid `{uuid_str}`: {e}"))?;
        let canon = parsed.hyphenated().to_string();

        if kind != BlobKind::Quarantine {
            if let Some(aid) = account_id {
                let _ = self.with_account_db(aid, false, |conn| {
                    conn.execute(
                        "DELETE FROM blobs WHERE kind = ?1 AND uuid = ?2",
                        params![kind.tag_id() as i64, &canon],
                    )
                    .map_err(|e| format!("delete blobdb row failed: {e}"))?;
                    Ok(())
                })?;
            }
        }

        let bucketed = self.bucketed_object_path(kind, &canon)?;
        if bucketed.exists() {
            std::fs::remove_file(&bucketed).map_err(|e| format!("delete blob failed: {e}"))?;
        }
        if kind != BlobKind::Quarantine {
            let legacy = self.legacy_flat_object_path(kind, &canon)?;
            if legacy.exists() {
                std::fs::remove_file(&legacy)
                    .map_err(|e| format!("delete legacy blob failed: {e}"))?;
            }
        }
        Ok(())
    }

    /// O(1) deletion of an account's small-blob SQLCipher database and WAL/SHM sidecars.
    pub fn delete_account_store(&self, account_id: &str) -> Result<bool, String> {
        let hash16 = Self::account_db_hash(account_id);
        {
            let mut handles = self.db_handles.lock().unwrap_or_else(|e| e.into_inner());
            handles.remove(&hash16);
        }
        let db_path = self.account_db_path_for_hash(&hash16);
        let mut removed_any = false;
        for path in [
            db_path.clone(),
            PathBuf::from(format!("{}-wal", db_path.display())),
            PathBuf::from(format!("{}-shm", db_path.display())),
        ] {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("remove account blobdb {} failed: {e}", path.display()))?;
                removed_any = true;
            }
        }
        Ok(removed_any)
    }

    /// Deletes orphan rows not present in `live_refs` (`(kind_tag, uuid)`) from one account DB
    /// and executes `PRAGMA incremental_vacuum(vacuum_pages)` to return freed pages to the OS.
    pub fn gc_and_vacuum_account(
        &self,
        account_id: &str,
        live_refs: &HashSet<(u8, String)>,
        vacuum_pages: u32,
    ) -> Result<BlobGcStats, String> {
        let db_path = self.account_db_path(account_id);
        if !db_path.exists() {
            return Ok(BlobGcStats::default());
        }
        let bytes_before = file_size_with_sidecars(&db_path);
        let orphan_rows_deleted = self
            .with_account_db(account_id, false, |conn| {
                let mut orphans: Vec<(i64, String)> = Vec::new();
                {
                    let mut stmt = conn
                        .prepare("SELECT kind, uuid FROM blobs")
                        .map_err(|e| format!("prepare blobdb gc scan: {e}"))?;
                    let rows = stmt
                        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                        .map_err(|e| format!("query blobdb gc scan: {e}"))?;
                    for item in rows {
                        let (k, u) = item.map_err(|e| format!("row blobdb gc scan: {e}"))?;
                        if !live_refs.contains(&(k as u8, u.clone())) {
                            orphans.push((k, u));
                        }
                    }
                }
                let deleted = orphans.len();
                if !orphans.is_empty() {
                    let tx = conn
                        .unchecked_transaction()
                        .map_err(|e| format!("begin blobdb gc tx: {e}"))?;
                    {
                        let mut del_stmt = tx
                            .prepare("DELETE FROM blobs WHERE kind = ?1 AND uuid = ?2")
                            .map_err(|e| format!("prepare blobdb gc delete: {e}"))?;
                        for (k, u) in &orphans {
                            del_stmt
                                .execute(params![k, u])
                                .map_err(|e| format!("execute blobdb gc delete: {e}"))?;
                        }
                    }
                    tx.commit()
                        .map_err(|e| format!("commit blobdb gc tx: {e}"))?;
                }
                if vacuum_pages > 0 {
                    let _ = conn.execute_batch(&format!(
                        "PRAGMA incremental_vacuum({vacuum_pages});
                         PRAGMA wal_checkpoint(PASSIVE);"
                    ));
                }
                Ok(deleted)
            })?
            .unwrap_or(0);
        let bytes_after = file_size_with_sidecars(&db_path);
        Ok(BlobGcStats {
            orphan_rows_deleted,
            bytes_before,
            bytes_after,
        })
    }

    /// Runs lightweight `PRAGMA incremental_vacuum` + passive WAL checkpoint on all existing
    /// account small-blob databases without creating any new files.
    pub fn incremental_vacuum_all(&self, pages_per_db: u32) -> Result<usize, String> {
        if pages_per_db == 0 {
            return Ok(0);
        }
        let mut hashes: Vec<String> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.root_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if let Some(rest) = s.strip_prefix("acct_") {
                    if let Some(hash) = rest.strip_suffix(".db") {
                        if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                            hashes.push(hash.to_owned());
                        }
                    }
                }
            }
        }
        let mut touched = 0usize;
        let mut handles = self.db_handles.lock().unwrap_or_else(|e| e.into_inner());
        for hash in hashes {
            if !handles.contains_key(&hash) {
                let path = self.account_db_path_for_hash(&hash);
                match Self::open_blob_db_conn(&path, &self.blob_db_key) {
                    Ok(conn) => {
                        handles.insert(hash.clone(), conn);
                    }
                    Err(_) => continue,
                }
            }
            if let Some(conn) = handles.get(&hash) {
                let _ = conn.execute_batch(&format!(
                    "PRAGMA incremental_vacuum({pages_per_db});
                     PRAGMA wal_checkpoint(PASSIVE);"
                ));
                touched += 1;
            }
        }
        Ok(touched)
    }

    /// Returns the root directory containing `acct_*.db`, `objects/`, and `quarantine/`.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Flushes and truncates WAL files on all currently open account small-blob databases
    /// before taking a consistent snapshot copy or migrating the data directory.
    pub fn checkpoint_all_account_dbs(&self) -> Result<(), String> {
        let handles = self.db_handles.lock().unwrap_or_else(|e| e.into_inner());
        for (hash, conn) in handles.iter() {
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .map_err(|e| format!("checkpoint blob DB acct_{hash} failed: {e}"))?;
        }
        Ok(())
    }

    /// Inspects disk layout directly to summarize tiered storage footprint.
    pub fn storage_stats(&self) -> BlobStorageStats {
        let mut stats = BlobStorageStats::default();
        if let Ok(entries) = std::fs::read_dir(&self.root_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if s.starts_with("acct_") && s.ends_with(".db") {
                    stats.account_db_count += 1;
                    stats.account_db_bytes =
                        stats.account_db_bytes.saturating_add(file_size_with_sidecars(&path));
                }
            }
        }
        let objects_dir = self.root_dir.join("objects");
        if let Ok(entries) = std::fs::read_dir(&objects_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        if path.extension().and_then(|e| e.to_str()) == Some("bin") {
                            stats.legacy_flat_file_count += 1;
                            stats.legacy_flat_file_bytes =
                                stats.legacy_flat_file_bytes.saturating_add(meta.len());
                        }
                    } else if meta.is_dir() {
                        if let Ok(sub) = std::fs::read_dir(&path) {
                            for sub_entry in sub.flatten() {
                                if let Ok(sm) = sub_entry.metadata() {
                                    if sm.is_file()
                                        && sub_entry.path().extension().and_then(|e| e.to_str())
                                            == Some("bin")
                                    {
                                        stats.bucketed_file_count += 1;
                                        stats.bucketed_file_bytes =
                                            stats.bucketed_file_bytes.saturating_add(sm.len());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let quar_dir = self.root_dir.join("quarantine");
        if let Ok(entries) = std::fs::read_dir(&quar_dir) {
            for entry in entries.flatten() {
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() && entry.path().extension().and_then(|e| e.to_str()) == Some("bin")
                    {
                        stats.quarantine_file_count += 1;
                        stats.quarantine_file_bytes =
                            stats.quarantine_file_bytes.saturating_add(meta.len());
                    }
                }
            }
        }
        stats
    }

    /// Migrates up to `max_batch` legacy flat `objects/<uuid>.bin` files driven by
    /// `MailDatabase` live references (`(account_id, kind_tag, uuid)`), required because
    /// `TMBL1` AAD binds `account_id` and `kind`.
    /// Small blobs are re-encoded to compressed `TMBL2` inside one transaction per account;
    /// old `.bin` files are deleted ONLY after the SQLCipher commit succeeds.
    pub fn migrate_legacy_refs_batch(
        &self,
        refs: &[BlobRefRecord],
        max_batch: usize,
    ) -> Result<LegacyMigrationBatchReport, String> {
        let mut report = LegacyMigrationBatchReport::default();
        if max_batch == 0 {
            report.remaining_legacy_files = self.storage_stats().legacy_flat_file_count;
            return Ok(report);
        }

        let mut staged_by_acct: HashMap<String, Vec<(EncodedBlobFrame, PathBuf, u64)>> =
            HashMap::new();
        let mut seen = HashSet::new();

        for r in refs {
            if report.processed >= max_batch {
                break;
            }
            let Some(kind) = BlobKind::from_tag_id(r.kind_tag) else {
                continue;
            };
            if kind == BlobKind::Quarantine {
                continue;
            }
            if !seen.insert((r.kind_tag, r.uuid.clone())) {
                continue;
            }
            let Ok(legacy_path) = self.legacy_flat_object_path(kind, &r.uuid) else {
                continue;
            };
            if !legacy_path.exists() {
                continue;
            }

            report.processed += 1;
            let raw = match std::fs::read(&legacy_path) {
                Ok(b) => b,
                Err(_) => {
                    report.failed += 1;
                    continue;
                }
            };
            let orig_len = raw.len() as u64;
            report.bytes_before = report.bytes_before.saturating_add(orig_len);

            let plain = match self.decode_frame(&r.account_id, kind, &r.uuid, &raw) {
                Ok(p) => p,
                Err(_) => {
                    report.failed += 1;
                    continue;
                }
            };
            let encoded =
                match self.encode_frame(&r.account_id, kind, r.uuid.clone(), &plain, true) {
                    Ok(e) => e,
                    Err(_) => {
                        report.failed += 1;
                        continue;
                    }
                };
            if encoded.frame.len() <= SMALL_BLOB_INLINE_THRESHOLD {
                staged_by_acct
                    .entry(r.account_id.clone())
                    .or_default()
                    .push((encoded, legacy_path, orig_len));
            } else {
                let bucketed = match self.bucketed_object_path(kind, &r.uuid) {
                    Ok(p) => p,
                    Err(_) => {
                        report.failed += 1;
                        continue;
                    }
                };
                if self.write_frame_atomic(&bucketed, &encoded.frame).is_ok() {
                    let _ = std::fs::remove_file(&legacy_path);
                    report.bytes_after = report
                        .bytes_after
                        .saturating_add(encoded.frame.len() as u64);
                    report.moved_to_bucket += 1;
                } else {
                    report.failed += 1;
                }
            }
        }

        for (account_id, batch) in staged_by_acct {
            let commit_res = self.with_account_db(&account_id, true, |conn| {
                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| format!("begin migrate tx failed: {e}"))?;
                {
                    let mut stmt = tx
                        .prepare(
                            "INSERT INTO blobs (kind, uuid, flags, byte_len, sha256, data)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                             ON CONFLICT(kind, uuid) DO UPDATE SET
                                flags = excluded.flags,
                                byte_len = excluded.byte_len,
                                sha256 = excluded.sha256,
                                data = excluded.data",
                        )
                        .map_err(|e| format!("prepare migrate insert: {e}"))?;
                    for (enc, _, _) in &batch {
                        stmt.execute(params![
                            enc.kind.tag_id() as i64,
                            &enc.uuid,
                            enc.flags as i64,
                            enc.byte_len as i64,
                            &enc.sha256_hex,
                            &enc.frame,
                        ])
                        .map_err(|e| format!("execute migrate insert: {e}"))?;
                    }
                }
                tx.commit()
                    .map_err(|e| format!("commit migrate tx failed: {e}"))?;
                Ok(())
            });
            if commit_res.is_ok() {
                for (enc, legacy_path, _) in batch {
                    report.bytes_after =
                        report.bytes_after.saturating_add(enc.frame.len() as u64);
                    let _ = std::fs::remove_file(&legacy_path);
                    report.migrated_to_db += 1;
                }
            } else {
                report.failed += batch.len();
            }
        }

        report.remaining_legacy_files = self.storage_stats().legacy_flat_file_count;
        Ok(report)
    }

    /// Removes legacy flat `objects/<uuid>.bin` files whose UUID is absent from `live_uuids`
    /// (called only after live migration has finished processing referenced files).
    pub fn cleanup_orphan_legacy_files(
        &self,
        live_uuids: &HashSet<String>,
    ) -> Result<usize, String> {
        let mut removed = 0usize;
        let objects_dir = self.root_dir.join("objects");
        let Ok(entries) = std::fs::read_dir(&objects_dir) else {
            return Ok(0);
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("bin") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if Uuid::parse_str(stem).is_ok()
                && !live_uuids.contains(stem)
                && std::fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }

    #[cfg(test)]
    fn write_legacy_v1_for_test(
        &self,
        account_id: &str,
        kind: BlobKind,
        plaintext: &[u8],
    ) -> BlobReceipt {
        let uuid_str = Uuid::new_v4().hyphenated().to_string();
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).unwrap();
        let cipher = ChaCha20Poly1305::new_from_slice(self.blob_key.as_bytes()).unwrap();
        let aad = format!("tmail-blob-v1:{account_id}:{uuid_str}:{}", kind.tag());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        let mut frame = Vec::with_capacity(HEADER_LEN_V1 + ciphertext.len());
        frame.extend_from_slice(MAGIC_V1);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&ciphertext);
        let path = self.legacy_flat_object_path(kind, &uuid_str).unwrap();
        std::fs::write(&path, &frame).unwrap();
        BlobReceipt {
            uuid: uuid_str,
            sha256_hex: sha256_hex(plaintext),
            byte_len: plaintext.len() as u64,
            kind,
        }
    }
}

fn derive_fallback_blob_db_key(blob_key: &SecretKey) -> Result<SecretKey, String> {
    let hk = Hkdf::<Sha256>::new(Some(b"tmail-blobdb-fallback-salt-v1"), blob_key.as_bytes());
    let mut out = [0u8; 32];
    hk.expand(b"tmail-sqlcipher-blobdb-v1", &mut out)
        .map_err(|_| "HKDF expansion for blob_db_key failed".to_owned())?;
    Ok(SecretKey::from_bytes(out))
}

fn file_size_with_sidecars(db_path: &Path) -> u64 {
    let mut total = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    for suffix in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{}", db_path.display(), suffix));
        total = total.saturating_add(std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0));
    }
    total
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_blobs_route_to_account_sqlcipher_db_and_verify_aad_and_tampering() {
        let dir = std::env::temp_dir().join(format!("tmail-blob-tier-{}", Uuid::new_v4()));
        let key = SecretKey::from_bytes([0x11; 32]);
        let db_key = SecretKey::from_bytes([0x22; 32]);
        let store = EncryptedBlobStore::new_tiered(&dir, key, db_key).expect("init tiered store");

        let payload = "<html><body>".to_owned() + &"Sensitive HTML mail body! ".repeat(200) + "</body></html>";
        let rec = store
            .put_blob("acct-a", BlobKind::RawMessage, payload.as_bytes())
            .expect("put small blob");

        // Must be stored inside hashed SQLCipher acct_*.db, with ZERO .bin files in objects/.
        let stats = store.storage_stats();
        assert_eq!(stats.account_db_count, 1);
        assert_eq!(stats.bucketed_file_count, 0);
        assert_eq!(stats.legacy_flat_file_count, 0);

        let db_path = store.account_db_path("acct-a");
        let db_bytes = std::fs::read(&db_path).expect("read raw db bytes");
        assert!(!db_bytes.windows(16).any(|w| w == b"Sensitive HTML m"));
        assert!(!db_path.to_string_lossy().contains("acct-a"));

        let got = store
            .get_blob("acct-a", BlobKind::RawMessage, &rec.uuid, Some(&rec.sha256_hex))
            .expect("read small blob");
        assert_eq!(got, payload.as_bytes());

        // Check compression actually kicked in (ratio >= 2x).
        let (flags, frame): (i64, Vec<u8>) = store
            .with_account_db("acct-a", false, |conn| {
                conn.query_row(
                    "SELECT flags, data FROM blobs WHERE kind = ?1 AND uuid = ?2",
                    params![BlobKind::RawMessage.tag_id() as i64, &rec.uuid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap()
            .unwrap();
        assert_eq!(flags, FLAG_DEFLATE as i64);
        assert!(frame.len() * 2 < payload.len());

        // Wrong account AAD must fail.
        assert!(
            store
                .get_blob("acct-b", BlobKind::RawMessage, &rec.uuid, None)
                .is_err()
        );

        // Flipping flags byte or ciphertext must fail AEAD authentication.
        let mut tampered_frame = frame.clone();
        tampered_frame[5] ^= 0x01;
        assert!(
            store
                .decode_frame("acct-a", BlobKind::RawMessage, &rec.uuid, &tampered_frame)
                .is_err()
        );
        let mut tampered_ct = frame;
        *tampered_ct.last_mut().unwrap() ^= 0x01;
        assert!(
            store
                .decode_frame("acct-a", BlobKind::RawMessage, &rec.uuid, &tampered_ct)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_incompressible_and_quarantine_blobs_route_to_bucketed_files() {
        let dir = std::env::temp_dir().join(format!("tmail-blob-large-{}", Uuid::new_v4()));
        let store =
            EncryptedBlobStore::new(&dir, SecretKey::from_bytes([0x33; 32])).expect("init store");

        let mut large = vec![0u8; SMALL_BLOB_INLINE_THRESHOLD + 64 * 1024];
        getrandom::fill(&mut large).unwrap();
        let rec_large = store
            .put_blob("acct-big", BlobKind::Attachment, &large)
            .expect("put large blob");
        let bucket_path = store.bucketed_object_path(BlobKind::Attachment, &rec_large.uuid).unwrap();
        assert!(bucket_path.exists());
        assert_eq!(
            bucket_path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()),
            Some(&rec_large.uuid[..2])
        );

        let rec_quar = store
            .put_blob("acct-big", BlobKind::Quarantine, b"suspicious sample payload")
            .expect("put quarantine blob");
        let stats = store.storage_stats();
        assert_eq!(stats.account_db_count, 0);
        assert_eq!(stats.bucketed_file_count, 1);
        assert_eq!(stats.quarantine_file_count, 1);

        assert_eq!(
            store
                .get_blob("acct-big", BlobKind::Attachment, &rec_large.uuid, Some(&rec_large.sha256_hex))
                .unwrap(),
            large
        );
        assert_eq!(
            store
                .get_blob("acct-big", BlobKind::Quarantine, &rec_quar.uuid, Some(&rec_quar.sha256_hex))
                .unwrap(),
            b"suspicious sample payload"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_tmbl1_read_migration_idempotency_gc_and_account_drop_work() {
        let dir = std::env::temp_dir().join(format!("tmail-blob-mig-{}", Uuid::new_v4()));
        let store =
            EncryptedBlobStore::new(&dir, SecretKey::from_bytes([0x44; 32])).expect("init store");

        let small_msg = "Hello legacy TMBL1 ".repeat(100);
        let r1 = store.write_legacy_v1_for_test("acct-m", BlobKind::RawMessage, small_msg.as_bytes());
        let mut big_msg = vec![0u8; SMALL_BLOB_INLINE_THRESHOLD + 32 * 1024];
        getrandom::fill(&mut big_msg).unwrap();
        let r2 = store.write_legacy_v1_for_test("acct-m", BlobKind::Attachment, &big_msg);
        let orphan = store.write_legacy_v1_for_test("acct-m", BlobKind::RawMessage, b"orphan data");

        // Pre-migration reads must succeed seamlessly.
        assert_eq!(
            store.get_blob("acct-m", BlobKind::RawMessage, &r1.uuid, Some(&r1.sha256_hex)).unwrap(),
            small_msg.as_bytes()
        );
        assert_eq!(store.storage_stats().legacy_flat_file_count, 3);

        let refs = vec![
            BlobRefRecord {
                account_id: "acct-m".to_owned(),
                kind_tag: BlobKind::RawMessage.tag_id(),
                uuid: r1.uuid.clone(),
            },
            BlobRefRecord {
                account_id: "acct-m".to_owned(),
                kind_tag: BlobKind::Attachment.tag_id(),
                uuid: r2.uuid.clone(),
            },
        ];
        let mig = store.migrate_legacy_refs_batch(&refs, 10).unwrap();
        assert_eq!(mig.migrated_to_db, 1);
        assert_eq!(mig.moved_to_bucket, 1);
        assert_eq!(mig.failed, 0);
        assert_eq!(mig.remaining_legacy_files, 1);

        // Idempotent second pass does nothing.
        let mig2 = store.migrate_legacy_refs_batch(&refs, 10).unwrap();
        assert_eq!(mig2.processed, 0);

        // Cleanup unreferenced orphan legacy file.
        let live_uuids: HashSet<String> = refs.iter().map(|r| r.uuid.clone()).collect();
        assert_eq!(store.cleanup_orphan_legacy_files(&live_uuids).unwrap(), 1);
        assert_eq!(store.storage_stats().legacy_flat_file_count, 0);
        let _ = orphan;

        // Post-migration data intact.
        assert_eq!(
            store.get_blob("acct-m", BlobKind::RawMessage, &r1.uuid, Some(&r1.sha256_hex)).unwrap(),
            small_msg.as_bytes()
        );
        assert_eq!(
            store.get_blob("acct-m", BlobKind::Attachment, &r2.uuid, Some(&r2.sha256_hex)).unwrap(),
            big_msg
        );

        // Insert batch, delete 60%, verify GC + incremental vacuum works cleanly.
        let mut live_refs: HashSet<(u8, String)> = HashSet::new();
        live_refs.insert((BlobKind::RawMessage.tag_id(), r1.uuid.clone()));
        let filler = "x".repeat(40_000);
        let batch_items: Vec<(BlobKind, &[u8])> = (0..40)
            .map(|_| (BlobKind::RawMessage, filler.as_bytes()))
            .collect();
        let receipts = store.put_blobs_batch("acct-m", &batch_items).unwrap();
        assert_eq!(receipts.len(), 40);
        // Mark only 10 of them as live; 30 become DB orphans.
        for rec in receipts.iter().take(10) {
            live_refs.insert((BlobKind::RawMessage.tag_id(), rec.uuid.clone()));
        }
        let gc = store.gc_and_vacuum_account("acct-m", &live_refs, 512).unwrap();
        assert_eq!(gc.orphan_rows_deleted, 30);

        // O(1) account store deletion removes acct_*.db immediately.
        assert!(store.delete_account_store("acct-m").unwrap());
        assert!(!store.account_db_path("acct-m").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incompressible_small_blob_stores_raw_flag_without_bloat() {
        let dir = std::env::temp_dir().join(format!("tmail-blob-raw-{}", Uuid::new_v4()));
        let store =
            EncryptedBlobStore::new(&dir, SecretKey::from_bytes([0x55; 32])).expect("init store");
        let mut rnd = vec![0u8; 4096];
        getrandom::fill(&mut rnd).unwrap();
        let rec = store.put_blob("acct-r", BlobKind::Attachment, &rnd).unwrap();
        let flags: i64 = store
            .with_account_db("acct-r", false, |conn| {
                conn.query_row(
                    "SELECT flags FROM blobs WHERE kind = ?1 AND uuid = ?2",
                    params![BlobKind::Attachment.tag_id() as i64, &rec.uuid],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())
            })
            .unwrap()
            .unwrap();
        assert_eq!(flags, FLAG_RAW as i64);
        assert_eq!(
            store
                .get_blob("acct-r", BlobKind::Attachment, &rec.uuid, Some(&rec.sha256_hex))
                .unwrap(),
            rnd
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deflate_bomb_payload_exceeding_cap_is_rejected() {
        let dir = std::env::temp_dir().join(format!("tmail-blob-bomb-{}", Uuid::new_v4()));
        let store =
            EncryptedBlobStore::new(&dir, SecretKey::from_bytes([0x66; 32])).expect("init store");
        let huge_zeros = vec![0u8; MAX_BLOB_DECOMPRESSED_BYTES + 4096];
        let uuid_str = Uuid::new_v4().hyphenated().to_string();
        let encoded = store
            .encode_frame("acct-z", BlobKind::RawMessage, uuid_str.clone(), &huge_zeros, true)
            .expect("encode oversized zero payload");
        assert_eq!(encoded.flags, FLAG_DEFLATE);
        // Compressed frame achieves >60x ratio yet decompression must be rejected!
        assert!(encoded.frame.len() < 1024 * 1024);
        let err = store
            .decode_frame("acct-z", BlobKind::RawMessage, &uuid_str, &encoded.frame)
            .expect_err("must reject bomb exceeding MAX_BLOB_DECOMPRESSED_BYTES");
        assert!(err.contains("safety cap"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
