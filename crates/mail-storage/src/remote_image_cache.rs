//! Dedicated, isolated encrypted cache bucket for authorized loaded remote images.
//!
//! Layout under `<data_dir>/remote_image_cache/`:
//! - `cache.db`: dedicated SQLCipher 4 database encrypted with an HKDF-separated
//!   subkey (`tmail-remote-image-cache-db-v1`), storing message-bound metadata and
//!   inline `TMBL2` AEAD-encrypted PNG payloads `<= 256 KiB`.
//! - `objects/<xx>/<uuid>.bin`: 256-bucket directory storing `TMBL2` AEAD-encrypted
//!   PNG payloads `> 256 KiB`.
//!
//! Privacy & lifecycle invariants:
//! - Completely separate from `tmail.db` and `blobs/` so `TMBK1` backups stay lean
//!   and clearing/evicting remote images never fragments core mail storage.
//! - Strictly keyed by `(account_id, message_id, url_sha256)` — zero cross-message
//!   sharing or tracking leakage.
//! - Enforces user-configurable LRU byte quota immediately on write and cap shrink.
//! - Cascaded delete hooks remove all bound images when messages or accounts are deleted,
//!   plus an orphan reconciliation sweep against live `message_id`s in `tmail.db`.

use crate::crypto::SecretKey;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

const MAGIC_V1: &[u8; 5] = b"TMRG1";
const HEADER_LEN_V1: usize = 5 + 12; // magic(5) + nonce(12)
pub const INLINE_THRESHOLD_BYTES: usize = 256 * 1024;
pub const MIN_REMOTE_IMAGE_CACHE_MIB: u32 = 16;
pub const MAX_REMOTE_IMAGE_CACHE_MIB: u32 = 10_240;
pub const DEFAULT_REMOTE_IMAGE_CACHE_MIB: u32 = 128;

const CACHE_DB_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS cached_remote_images (
    account_id     TEXT    NOT NULL,
    message_id     TEXT    NOT NULL,
    url_sha256     TEXT    NOT NULL,
    url            TEXT    NOT NULL,
    blob_uuid      TEXT,
    inline_data    BLOB,
    byte_len       INTEGER NOT NULL,
    width          INTEGER NOT NULL DEFAULT 0,
    height         INTEGER NOT NULL DEFAULT 0,
    cached_at_ms   INTEGER NOT NULL,
    last_access_ms INTEGER NOT NULL,
    PRIMARY KEY (account_id, message_id, url_sha256)
);
CREATE INDEX IF NOT EXISTS idx_rimg_msg  ON cached_remote_images(message_id);
CREATE INDEX IF NOT EXISTS idx_rimg_acct ON cached_remote_images(account_id);
CREATE INDEX IF NOT EXISTS idx_rimg_lru  ON cached_remote_images(last_access_ms ASC);
";

/// Disk & logical usage summary of the dedicated remote-image cache bucket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteImageCacheStats {
    pub image_count: usize,
    pub message_count: usize,
    pub total_bytes: u64,
    pub large_file_count: usize,
    pub disk_bytes: u64,
}

/// One authorized PNG image bound to a specific `(account_id, message_id)`.
#[derive(Debug, Clone)]
pub struct RemoteImageCacheInput {
    pub url: String,
    pub png_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// Cached remote image restored offline for a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedRemoteImageEntry {
    pub url: String,
    pub png_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

pub struct RemoteImageCacheStore {
    root_dir: PathBuf,
    db_path: PathBuf,
    objects_dir: PathBuf,
    aead_key: SecretKey,
    conn: Mutex<Connection>,
}

fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn derive_cache_keys(master_key: &SecretKey) -> Result<(SecretKey, SecretKey), String> {
    let hk = Hkdf::<Sha256>::new(Some(b"tmail-vault-salt-v1"), master_key.as_bytes());
    let mut db_key = [0u8; 32];
    hk.expand(b"tmail-remote-image-cache-db-v1", &mut db_key)
        .map_err(|_| "HKDF expand remote image cache db key failed".to_owned())?;
    let mut aead_key = [0u8; 32];
    hk.expand(b"tmail-remote-image-cache-aead-v1", &mut aead_key)
        .map_err(|_| "HKDF expand remote image cache aead key failed".to_owned())?;
    Ok((SecretKey::from_bytes(db_key), SecretKey::from_bytes(aead_key)))
}

fn open_cache_db(path: &Path, db_key: &SecretKey) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create remote image cache dir failed: {e}"))?;
    }
    let conn = Connection::open(path)
        .map_err(|e| format!("open remote image cache db {} failed: {e}", path.display()))?;
    let hex_key = db_key.to_hex_zeroizing();
    let pragma_key = zeroize::Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex_key.as_str()));
    conn.execute_batch(&pragma_key)
        .map_err(|e| format!("apply SQLCipher key on remote image cache failed: {e}"))?;
    drop(pragma_key);
    drop(hex_key);

    conn.execute_batch(
        "PRAGMA cipher_compatibility = 4;
         PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA temp_store = MEMORY;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA journal_size_limit = 8388608;
         PRAGMA secure_delete = ON;",
    )
    .map_err(|e| format!("configure remote image cache pragmas failed: {e}"))?;

    let cipher_ver: Option<String> = conn
        .query_row("PRAGMA cipher_version;", [], |r| r.get(0))
        .optional()
        .map_err(|e| format!("query remote image cache cipher_version failed: {e}"))?;
    if cipher_ver.as_deref().unwrap_or("").is_empty() {
        return Err("SQLCipher cipher_version is empty on remote image cache".to_owned());
    }
    conn.execute_batch(CACHE_DB_SCHEMA_SQL)
        .map_err(|e| format!("init remote image cache schema failed: {e}"))?;
    Ok(conn)
}

fn dir_size_bytes(root: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            sum = sum.saturating_add(dir_size_bytes(&p));
        } else if let Ok(m) = entry.metadata() {
            sum = sum.saturating_add(m.len());
        }
    }
    sum
}

impl RemoteImageCacheStore {
    pub fn open(root_dir: &Path, master_key: &SecretKey) -> Result<Self, String> {
        let objects_dir = root_dir.join("objects");
        std::fs::create_dir_all(&objects_dir)
            .map_err(|e| format!("create remote image cache objects dir failed: {e}"))?;
        let db_path = root_dir.join("cache.db");
        let (db_key, aead_key) = derive_cache_keys(master_key)?;
        let conn = open_cache_db(&db_path, &db_key)?;
        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            db_path,
            objects_dir,
            aead_key,
            conn: Mutex::new(conn),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn object_path(&self, uuid_str: &str) -> Result<PathBuf, String> {
        let parsed = Uuid::parse_str(uuid_str)
            .map_err(|e| format!("invalid remote image blob uuid `{uuid_str}`: {e}"))?;
        let canon = parsed.hyphenated().to_string();
        let prefix = &canon[..2];
        Ok(self.objects_dir.join(prefix).join(format!("{canon}.bin")))
    }

    fn write_object_atomic(&self, uuid_str: &str, frame: &[u8]) -> Result<(), String> {
        let path = self.object_path(uuid_str)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create rimg bucket dir failed: {e}"))?;
        }
        let tmp = path.with_extension("bin.tmp");
        std::fs::write(&tmp, frame).map_err(|e| format!("write rimg tmp failed: {e}"))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("rename rimg object failed: {e}"))?;
        Ok(())
    }

    fn remove_object_quiet(&self, uuid_str: &str) {
        if let Ok(path) = self.object_path(uuid_str) {
            let _ = std::fs::remove_file(path);
        }
    }

    fn encrypt_png(
        &self,
        account_id: &str,
        message_id: &str,
        url_sha256: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|e| format!("rimg nonce RNG failed: {e}"))?;
        let cipher = ChaCha20Poly1305::new_from_slice(self.aead_key.as_bytes())
            .map_err(|_| "init rimg AEAD cipher failed".to_owned())?;
        let aad = format!("tmail-rimg-v1:{account_id}:{message_id}:{url_sha256}");
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AEAD encrypt remote image failed".to_owned())?;
        let mut frame = Vec::with_capacity(HEADER_LEN_V1 + ct.len());
        frame.extend_from_slice(MAGIC_V1);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&ct);
        Ok(frame)
    }

    fn decrypt_png(
        &self,
        account_id: &str,
        message_id: &str,
        url_sha256: &str,
        frame: &[u8],
    ) -> Result<Vec<u8>, String> {
        if frame.len() < HEADER_LEN_V1 || &frame[..5] != MAGIC_V1 {
            return Err("invalid TMRG1 encrypted image header".to_owned());
        }
        let cipher = ChaCha20Poly1305::new_from_slice(self.aead_key.as_bytes())
            .map_err(|_| "init rimg AEAD cipher failed".to_owned())?;
        let aad = format!("tmail-rimg-v1:{account_id}:{message_id}:{url_sha256}");
        cipher
            .decrypt(
                Nonce::from_slice(&frame[5..HEADER_LEN_V1]),
                Payload {
                    msg: &frame[HEADER_LEN_V1..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "rimg AEAD authentication failed".to_owned())
    }

    /// Persists authorized PNG images bound strictly to `(account_id, message_id)` and
    /// immediately evicts least-recently-used entries if total bytes exceed `max_bytes`.
    /// Returns `(saved_count, evicted_count)`.
    pub fn put_batch(
        &self,
        account_id: &str,
        message_id: &str,
        entries: &[RemoteImageCacheInput],
        max_bytes: u64,
        now_ms: i64,
    ) -> Result<(usize, usize), String> {
        if entries.is_empty() || max_bytes == 0 {
            return Ok((0, 0));
        }
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut saved = 0usize;
        let mut old_uuids_to_unlink = Vec::new();
        {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("begin rimg put_batch tx failed: {e}"))?;
            for entry in entries {
                if entry.png_bytes.is_empty() || entry.png_bytes.len() as u64 > max_bytes {
                    continue;
                }
                let url_hash = sha256_hex(entry.url.as_bytes());
                let prev_uuid: Option<Option<String>> = tx
                    .query_row(
                        "SELECT blob_uuid FROM cached_remote_images
                         WHERE account_id = ?1 AND message_id = ?2 AND url_sha256 = ?3",
                        params![account_id, message_id, &url_hash],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| format!("lookup previous rimg entry failed: {e}"))?;
                if let Some(Some(old_u)) = prev_uuid {
                    old_uuids_to_unlink.push(old_u);
                }

                let frame = self.encrypt_png(account_id, message_id, &url_hash, &entry.png_bytes)?;
                let byte_len = frame.len() as i64;
                if frame.len() <= INLINE_THRESHOLD_BYTES {
                    tx.execute(
                        "INSERT INTO cached_remote_images
                            (account_id, message_id, url_sha256, url, blob_uuid, inline_data,
                             byte_len, width, height, cached_at_ms, last_access_ms)
                         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8, ?9, ?9)
                         ON CONFLICT(account_id, message_id, url_sha256) DO UPDATE SET
                            url = excluded.url,
                            blob_uuid = NULL,
                            inline_data = excluded.inline_data,
                            byte_len = excluded.byte_len,
                            width = excluded.width,
                            height = excluded.height,
                            cached_at_ms = excluded.cached_at_ms,
                            last_access_ms = excluded.last_access_ms",
                        params![
                            account_id,
                            message_id,
                            &url_hash,
                            &entry.url,
                            &frame,
                            byte_len,
                            entry.width as i64,
                            entry.height as i64,
                            now_ms
                        ],
                    )
                    .map_err(|e| format!("upsert inline rimg failed: {e}"))?;
                } else {
                    let blob_uuid = Uuid::new_v4().hyphenated().to_string();
                    self.write_object_atomic(&blob_uuid, &frame)?;
                    tx.execute(
                        "INSERT INTO cached_remote_images
                            (account_id, message_id, url_sha256, url, blob_uuid, inline_data,
                             byte_len, width, height, cached_at_ms, last_access_ms)
                         VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?9)
                         ON CONFLICT(account_id, message_id, url_sha256) DO UPDATE SET
                            url = excluded.url,
                            blob_uuid = excluded.blob_uuid,
                            inline_data = NULL,
                            byte_len = excluded.byte_len,
                            width = excluded.width,
                            height = excluded.height,
                            cached_at_ms = excluded.cached_at_ms,
                            last_access_ms = excluded.last_access_ms",
                        params![
                            account_id,
                            message_id,
                            &url_hash,
                            &entry.url,
                            &blob_uuid,
                            byte_len,
                            entry.width as i64,
                            entry.height as i64,
                            now_ms
                        ],
                    )
                    .map_err(|e| {
                        self.remove_object_quiet(&blob_uuid);
                        format!("upsert bucketed rimg failed: {e}")
                    })?;
                }
                saved += 1;
            }
            tx.commit()
                .map_err(|e| format!("commit rimg put_batch failed: {e}"))?;
        }
        for u in old_uuids_to_unlink {
            self.remove_object_quiet(&u);
        }
        let (evicted, _) = self.enforce_quota_locked(&mut conn, max_bytes)?;
        Ok((saved, evicted))
    }

    /// Reads and decrypts all cached remote images bound to `(account_id, message_id)`.
    /// Corrupt or missing-file rows are silently pruned. Updates `last_access_ms` on hit.
    pub fn get_for_message(
        &self,
        account_id: &str,
        message_id: &str,
        now_ms: i64,
    ) -> Result<Vec<CachedRemoteImageEntry>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let rows: Vec<(String, String, Option<String>, Option<Vec<u8>>, i64, i64)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT url_sha256, url, blob_uuid, inline_data, width, height
                     FROM cached_remote_images
                     WHERE account_id = ?1 AND message_id = ?2",
                )
                .map_err(|e| format!("prepare rimg lookup failed: {e}"))?;
            let mapped = stmt
                .query_map(params![account_id, message_id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })
                .map_err(|e| format!("query rimg lookup failed: {e}"))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("collect rimg rows failed: {e}"))?
        };
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(rows.len());
        let mut bad_hashes = Vec::new();
        for (url_hash, url, blob_uuid, inline_data, width, height) in rows {
            let frame_opt = if let Some(inline) = inline_data {
                Some(inline)
            } else if let Some(ref uuid) = blob_uuid {
                self.object_path(uuid)
                    .ok()
                    .and_then(|p| std::fs::read(p).ok())
            } else {
                None
            };
            let Some(frame) = frame_opt else {
                if let Some(ref uuid) = blob_uuid {
                    self.remove_object_quiet(uuid);
                }
                bad_hashes.push(url_hash);
                continue;
            };
            match self.decrypt_png(account_id, message_id, &url_hash, &frame) {
                Ok(png_bytes) => {
                    out.push(CachedRemoteImageEntry {
                        url,
                        png_bytes,
                        width: width.max(0) as u32,
                        height: height.max(0) as u32,
                    });
                }
                Err(_) => {
                    if let Some(ref uuid) = blob_uuid {
                        self.remove_object_quiet(uuid);
                    }
                    bad_hashes.push(url_hash);
                }
            }
        }
        for bad in bad_hashes {
            let _ = conn.execute(
                "DELETE FROM cached_remote_images
                 WHERE account_id = ?1 AND message_id = ?2 AND url_sha256 = ?3",
                params![account_id, message_id, &bad],
            );
        }
        if !out.is_empty() {
            let _ = conn.execute(
                "UPDATE cached_remote_images SET last_access_ms = ?1
                 WHERE account_id = ?2 AND message_id = ?3",
                params![now_ms, account_id, message_id],
            );
        }
        Ok(out)
    }

    fn enforce_quota_locked(
        &self,
        conn: &mut Connection,
        max_bytes: u64,
    ) -> Result<(usize, u64), String> {
        let mut total: u64 = conn
            .query_row(
                "SELECT COALESCE(SUM(byte_len), 0) FROM cached_remote_images",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("sum rimg bytes failed: {e}"))?
            .max(0) as u64;
        if total <= max_bytes {
            return Ok((0, 0));
        }
        let victims: Vec<(String, String, String, Option<String>, u64)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT account_id, message_id, url_sha256, blob_uuid, byte_len
                     FROM cached_remote_images
                     ORDER BY last_access_ms ASC",
                )
                .map_err(|e| format!("prepare rimg lru query failed: {e}"))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get::<_, i64>(4)?.max(0) as u64,
                    ))
                })
                .map_err(|e| format!("query rimg lru failed: {e}"))?;
            let mut picked = Vec::new();
            for row in rows {
                let item = row.map_err(|e| format!("read rimg lru row failed: {e}"))?;
                let blen = item.4;
                picked.push(item);
                total = total.saturating_sub(blen);
                if total <= max_bytes {
                    break;
                }
            }
            picked
        };
        if victims.is_empty() {
            return Ok((0, 0));
        }
        let mut freed = 0u64;
        let mut uuids = Vec::new();
        {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("begin rimg evict tx failed: {e}"))?;
            for (aid, mid, hash, blob_uuid, blen) in &victims {
                tx.execute(
                    "DELETE FROM cached_remote_images
                     WHERE account_id = ?1 AND message_id = ?2 AND url_sha256 = ?3",
                    params![aid, mid, hash],
                )
                .map_err(|e| format!("delete evicted rimg row failed: {e}"))?;
                freed = freed.saturating_add(*blen);
                if let Some(u) = blob_uuid {
                    uuids.push(u.clone());
                }
            }
            tx.commit()
                .map_err(|e| format!("commit rimg evict tx failed: {e}"))?;
        }
        for u in uuids {
            self.remove_object_quiet(&u);
        }
        let _ = conn.execute_batch("PRAGMA incremental_vacuum(256);");
        Ok((victims.len(), freed))
    }

    pub fn enforce_quota(&self, max_bytes: u64) -> Result<(usize, u64), String> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let res = self.enforce_quota_locked(&mut conn, max_bytes)?;
        if res.0 > 0 {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(res)
    }

    pub fn delete_for_messages(&self, message_ids: &[String]) -> Result<(usize, u64), String> {
        if message_ids.is_empty() {
            return Ok((0, 0));
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut deleted = 0usize;
        let mut freed = 0u64;
        let mut uuids = Vec::new();
        {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("begin rimg delete_for_messages tx failed: {e}"))?;
            for mid in message_ids {
                let rows: Vec<(Option<String>, u64)> = {
                    let mut stmt = tx
                        .prepare(
                            "SELECT blob_uuid, byte_len FROM cached_remote_images WHERE message_id = ?1",
                        )
                        .map_err(|e| format!("prepare rimg msg delete lookup: {e}"))?;
                    let mapped = stmt
                        .query_map(params![mid], |r| {
                            Ok((r.get(0)?, r.get::<_, i64>(1)?.max(0) as u64))
                        })
                        .map_err(|e| format!("query rimg msg delete lookup: {e}"))?;
                    mapped
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| format!("collect rimg msg delete lookup: {e}"))?
                };
                if rows.is_empty() {
                    continue;
                }
                for (u, blen) in rows {
                    if let Some(uuid) = u {
                        uuids.push(uuid);
                    }
                    freed = freed.saturating_add(blen);
                    deleted += 1;
                }
                tx.execute(
                    "DELETE FROM cached_remote_images WHERE message_id = ?1",
                    params![mid],
                )
                .map_err(|e| format!("delete rimg rows for message failed: {e}"))?;
            }
            tx.commit()
                .map_err(|e| format!("commit rimg delete_for_messages tx failed: {e}"))?;
        }
        for u in uuids {
            self.remove_object_quiet(&u);
        }
        if deleted > 0 {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(128);");
        }
        Ok((deleted, freed))
    }

    pub fn delete_for_account(&self, account_id: &str) -> Result<(usize, u64), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let rows: Vec<(Option<String>, u64)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT blob_uuid, byte_len FROM cached_remote_images WHERE account_id = ?1",
                )
                .map_err(|e| format!("prepare rimg acct delete lookup: {e}"))?;
            let mapped = stmt
                .query_map(params![account_id], |r| {
                    Ok((r.get(0)?, r.get::<_, i64>(1)?.max(0) as u64))
                })
                .map_err(|e| format!("query rimg acct delete lookup: {e}"))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("collect rimg acct delete lookup: {e}"))?
        };
        let mut freed = 0u64;
        let mut uuids = Vec::new();
        for (u, blen) in &rows {
            if let Some(uuid) = u {
                uuids.push(uuid.clone());
            }
            freed = freed.saturating_add(*blen);
        }
        conn.execute(
            "DELETE FROM cached_remote_images WHERE account_id = ?1",
            params![account_id],
        )
        .map_err(|e| format!("delete rimg rows for account failed: {e}"))?;
        for u in uuids {
            self.remove_object_quiet(&u);
        }
        if !rows.is_empty() {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(256);");
        }
        Ok((rows.len(), freed))
    }

    /// Removes any cached remote image whose `message_id` is no longer present in `tmail.db`
    /// and deletes any orphan `.bin` files under `objects/` not referenced by `cache.db`.
    pub fn reconcile_live_messages(
        &self,
        live_message_ids: &HashSet<String>,
    ) -> Result<(usize, u64), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let rows: Vec<(String, String, String, Option<String>, u64)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT account_id, message_id, url_sha256, blob_uuid, byte_len
                     FROM cached_remote_images",
                )
                .map_err(|e| format!("prepare rimg reconcile query: {e}"))?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get::<_, i64>(4)?.max(0) as u64,
                    ))
                })
                .map_err(|e| format!("query rimg reconcile: {e}"))?;
            mapped
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("collect rimg reconcile: {e}"))?
        };
        let mut live_uuids = HashSet::new();
        let mut dead = Vec::new();
        let mut freed = 0u64;
        for item in rows {
            if live_message_ids.contains(&item.1) {
                if let Some(ref u) = item.3 {
                    live_uuids.insert(u.clone());
                }
            } else {
                freed = freed.saturating_add(item.4);
                dead.push(item);
            }
        }
        let mut dead_uuids = Vec::new();
        if !dead.is_empty() {
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| format!("begin rimg reconcile tx: {e}"))?;
            for (aid, mid, hash, blob_uuid, _) in &dead {
                tx.execute(
                    "DELETE FROM cached_remote_images
                     WHERE account_id = ?1 AND message_id = ?2 AND url_sha256 = ?3",
                    params![aid, mid, hash],
                )
                .map_err(|e| format!("delete orphan rimg row: {e}"))?;
                if let Some(u) = blob_uuid {
                    dead_uuids.push(u.clone());
                }
            }
            tx.commit()
                .map_err(|e| format!("commit rimg reconcile tx: {e}"))?;
        }
        for u in dead_uuids {
            self.remove_object_quiet(&u);
        }
        // Sweep any stray unreferenced files inside `objects/`.
        let mut orphan_files = 0usize;
        if let Ok(buckets) = std::fs::read_dir(&self.objects_dir) {
            for bucket in buckets.flatten() {
                let bp = bucket.path();
                if !bp.is_dir() {
                    continue;
                }
                if let Ok(files) = std::fs::read_dir(&bp) {
                    for f in files.flatten() {
                        let fp = f.path();
                        let stem = fp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                        let is_tmp = fp.extension().and_then(|e| e.to_str()) == Some("tmp");
                        if is_tmp || !live_uuids.contains(stem) {
                            if let Ok(m) = fp.metadata() {
                                freed = freed.saturating_add(m.len());
                            }
                            if std::fs::remove_file(&fp).is_ok() {
                                orphan_files += 1;
                            }
                        }
                    }
                }
            }
        }
        if !dead.is_empty() || orphan_files > 0 {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(256); PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok((dead.len() + orphan_files, freed))
    }

    pub fn clear_all(&self) -> Result<(usize, u64), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (count, bytes): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(byte_len), 0) FROM cached_remote_images",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| format!("count rimg before clear failed: {e}"))?;
        conn.execute("DELETE FROM cached_remote_images", [])
            .map_err(|e| format!("clear cached_remote_images failed: {e}"))?;
        let _ = std::fs::remove_dir_all(&self.objects_dir);
        let _ = std::fs::create_dir_all(&self.objects_dir);
        let _ = conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);");
        Ok((count.max(0) as usize, bytes.max(0) as u64))
    }

    pub fn stats(&self) -> RemoteImageCacheStats {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (image_count, message_count, total_bytes, large_file_count) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(DISTINCT message_id), COALESCE(SUM(byte_len), 0),
                        COALESCE(SUM(CASE WHEN blob_uuid IS NOT NULL THEN 1 ELSE 0 END), 0)
                 FROM cached_remote_images",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as usize,
                        r.get::<_, i64>(1)?.max(0) as usize,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, i64>(3)?.max(0) as usize,
                    ))
                },
            )
            .unwrap_or((0, 0, 0, 0));
        drop(conn);
        let disk_bytes = dir_size_bytes(&self.root_dir);
        RemoteImageCacheStats {
            image_count,
            message_count,
            total_bytes,
            large_file_count,
            disk_bytes,
        }
    }

    pub fn checkpoint_wal_truncate(&self) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let _ = std::fs::metadata(&self.db_path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_inline_and_bucketed_encrypted_no_plaintext_and_cascades_deletes() {
        let dir = std::env::temp_dir().join(format!("tmail-rimg-test-{}", Uuid::new_v4()));
        let key = SecretKey::random().unwrap();
        let store = RemoteImageCacheStore::open(&dir, &key).unwrap();

        let small_png = b"\x89PNG\r\n\x1a\nSMALL_UNIQUE_SENTINEL_MARKER_12345".to_vec();
        let mut large_png = vec![0x42u8; INLINE_THRESHOLD_BYTES + 16_384];
        large_png[..16].copy_from_slice(b"\x89PNG\r\n\x1a\nLARGE_MK");

        let (saved, evicted) = store
            .put_batch(
                "acct-1",
                "msg-1",
                &[
                    RemoteImageCacheInput {
                        url: "https://cdn.example.invalid/small.png".to_owned(),
                        png_bytes: small_png.clone(),
                        width: 16,
                        height: 16,
                    },
                    RemoteImageCacheInput {
                        url: "https://cdn.example.invalid/large.png".to_owned(),
                        png_bytes: large_png.clone(),
                        width: 800,
                        height: 600,
                    },
                ],
                16 * 1024 * 1024,
                1000,
            )
            .unwrap();
        assert_eq!((saved, evicted), (2, 0));

        // Verify zero plaintext leakage on disk.
        let db_raw = std::fs::read(dir.join("cache.db")).unwrap();
        assert!(!db_raw.windows(12).any(|w| w == b"SMALL_UNIQUE"));
        assert_eq!(store.stats().large_file_count, 1);
        assert_eq!(store.stats().message_count, 1);

        // Add image for msg-2 (must be isolated from msg-1).
        store
            .put_batch(
                "acct-1",
                "msg-2",
                &[RemoteImageCacheInput {
                    url: "https://cdn.example.invalid/other.png".to_owned(),
                    png_bytes: small_png.clone(),
                    width: 8,
                    height: 8,
                }],
                16 * 1024 * 1024,
                2000,
            )
            .unwrap();
        assert_eq!(store.get_for_message("acct-1", "msg-1", 1500).unwrap().len(), 2);
        assert_eq!(store.get_for_message("acct-1", "msg-2", 2500).unwrap().len(), 1);
        assert!(store.get_for_message("acct-1", "msg-3", 2500).unwrap().is_empty());

        // Delete msg-1 -> bound images (including large bucketed file) removed; msg-2 intact.
        let (del_n, _) = store.delete_for_messages(&["msg-1".to_owned()]).unwrap();
        assert_eq!(del_n, 2);
        assert!(store.get_for_message("acct-1", "msg-1", 3000).unwrap().is_empty());
        assert_eq!(store.get_for_message("acct-1", "msg-2", 3000).unwrap().len(), 1);
        assert_eq!(store.stats().large_file_count, 0);

        // Enforce tight quota -> LRU trims cleanly.
        let (ev, _) = store.enforce_quota(0).unwrap();
        assert_eq!(ev, 1);
        assert_eq!(store.stats().image_count, 0);

        // Reconcile orphan check.
        store
            .put_batch(
                "acct-2",
                "msg-live",
                &[RemoteImageCacheInput {
                    url: "https://cdn.example.invalid/live.png".to_owned(),
                    png_bytes: small_png.clone(),
                    width: 4,
                    height: 4,
                }],
                16 * 1024 * 1024,
                4000,
            )
            .unwrap();
        store
            .put_batch(
                "acct-2",
                "msg-dead",
                &[RemoteImageCacheInput {
                    url: "https://cdn.example.invalid/dead.png".to_owned(),
                    png_bytes: small_png,
                    width: 4,
                    height: 4,
                }],
                16 * 1024 * 1024,
                4001,
            )
            .unwrap();
        let mut live = HashSet::new();
        live.insert("msg-live".to_owned());
        let (swept, _) = store.reconcile_live_messages(&live).unwrap();
        assert_eq!(swept, 1);
        assert_eq!(store.stats().image_count, 1);

        // Delete account cascade.
        let (acct_del, _) = store.delete_for_account("acct-2").unwrap();
        assert_eq!(acct_del, 1);
        assert_eq!(store.stats().image_count, 0);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
