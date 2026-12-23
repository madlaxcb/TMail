//! Per-object AEAD (`ChaCha20-Poly1305`) encrypted blob & quarantine store
//! keyed by random UUID filenames (zero plaintext or original filenames on disk).

use crate::crypto::SecretKey;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAGIC: &[u8; 5] = b"TMBL1";
const HEADER_LEN: usize = 5 + 12; // MAGIC + 96-bit nonce

/// Logical storage bucket for encrypted objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobKind {
    RawMessage,
    Attachment,
    Quarantine,
    Draft,
}

impl BlobKind {
    fn tag(self) -> &'static str {
        match self {
            BlobKind::RawMessage => "raw",
            BlobKind::Attachment => "att",
            BlobKind::Quarantine => "quar",
            BlobKind::Draft => "draft",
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

/// Encrypted object store backed by `ChaCha20Poly1305` and random UUID paths.
pub struct EncryptedBlobStore {
    root_dir: PathBuf,
    blob_key: SecretKey,
}

impl EncryptedBlobStore {
    pub fn new(root_dir: &Path, blob_key: SecretKey) -> Result<Self, String> {
        std::fs::create_dir_all(root_dir.join("objects"))
            .map_err(|e| format!("create blob objects dir failed: {e}"))?;
        std::fs::create_dir_all(root_dir.join("quarantine"))
            .map_err(|e| format!("create blob quarantine dir failed: {e}"))?;
        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            blob_key,
        })
    }

    fn object_path(&self, kind: BlobKind, uuid_str: &str) -> Result<PathBuf, String> {
        let parsed = Uuid::parse_str(uuid_str)
            .map_err(|e| format!("invalid blob uuid `{uuid_str}`: {e}"))?;
        Ok(self
            .root_dir
            .join(kind.subdir())
            .join(format!("{}.bin", parsed.hyphenated())))
    }

    pub fn put_blob(
        &self,
        account_id: &str,
        kind: BlobKind,
        plaintext: &[u8],
    ) -> Result<BlobReceipt, String> {
        let uuid_str = Uuid::new_v4().hyphenated().to_string();
        let path = self.object_path(kind, &uuid_str)?;
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|e| format!("blob nonce RNG failed: {e}"))?;

        let cipher = ChaCha20Poly1305::new_from_slice(self.blob_key.as_bytes())
            .map_err(|_| "init ChaCha20Poly1305 failed".to_owned())?;
        let aad = format!("tmail-blob-v1:{account_id}:{uuid_str}:{}", kind.tag());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AEAD encrypt blob failed".to_owned())?;

        let mut on_disk = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        on_disk.extend_from_slice(MAGIC);
        on_disk.extend_from_slice(&nonce_bytes);
        on_disk.extend_from_slice(&ciphertext);

        let tmp = path.with_extension("bin.tmp");
        std::fs::write(&tmp, &on_disk).map_err(|e| format!("write blob tmp failed: {e}"))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("rename blob failed: {e}"))?;

        Ok(BlobReceipt {
            uuid: uuid_str,
            sha256_hex: sha256_hex(plaintext),
            byte_len: plaintext.len() as u64,
            kind,
        })
    }

    pub fn get_blob(
        &self,
        account_id: &str,
        kind: BlobKind,
        uuid_str: &str,
        expected_sha256: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let path = self.object_path(kind, uuid_str)?;
        let raw = std::fs::read(&path)
            .map_err(|e| format!("read encrypted blob {} failed: {e}", path.display()))?;
        if raw.len() < HEADER_LEN || &raw[..5] != MAGIC {
            return Err("corrupt or invalid encrypted blob header".to_owned());
        }
        let nonce = Nonce::from_slice(&raw[5..HEADER_LEN]);
        let cipher = ChaCha20Poly1305::new_from_slice(self.blob_key.as_bytes())
            .map_err(|_| "init ChaCha20Poly1305 failed".to_owned())?;
        let aad = format!("tmail-blob-v1:{account_id}:{uuid_str}:{}", kind.tag());
        let plain = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &raw[HEADER_LEN..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AEAD tag verification failed (tampered blob or wrong account)".to_owned())?;

        if let Some(expected) = expected_sha256 {
            let actual = sha256_hex(&plain);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(format!("blob SHA-256 mismatch: expected {expected}, got {actual}"));
            }
        }
        Ok(plain)
    }

    pub fn delete_blob(&self, kind: BlobKind, uuid_str: &str) -> Result<(), String> {
        let path = self.object_path(kind, uuid_str)?;
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| format!("delete blob failed: {e}"))?;
        }
        Ok(())
    }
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
    fn encrypted_blob_roundtrip_detects_tampering_and_account_mismatch() {
        let dir = std::env::temp_dir().join(format!("tmail-blob-test-{}", Uuid::new_v4()));
        let key = SecretKey::from_bytes([0x11; 32]);
        let store = EncryptedBlobStore::new(&dir, key).expect("init blob store");

        let payload = b"Sensitive raw RFC5322 payload for UUID encryption check";
        let rec = store
            .put_blob("acct-a", BlobKind::RawMessage, payload)
            .expect("put blob");

        let raw_file = dir.join("objects").join(format!("{}.bin", rec.uuid));
        let disk = std::fs::read(&raw_file).expect("read blob file");
        assert!(!disk.windows(16).any(|w| w == b"Sensitive raw RF"));

        let got = store
            .get_blob("acct-a", BlobKind::RawMessage, &rec.uuid, Some(&rec.sha256_hex))
            .expect("decrypt blob");
        assert_eq!(got.as_slice(), payload);

        // Wrong account AAD must fail authentication
        assert!(
            store
                .get_blob("acct-b", BlobKind::RawMessage, &rec.uuid, None)
                .is_err()
        );

        // Flip 1 byte in ciphertext and verify AEAD rejection
        let mut tampered = disk;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        std::fs::write(&raw_file, tampered).unwrap();
        assert!(
            store
                .get_blob("acct-a", BlobKind::RawMessage, &rec.uuid, None)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
