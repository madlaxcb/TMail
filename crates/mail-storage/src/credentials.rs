//! AEAD-protected account credentials (`oauth_key` from `DerivedKeyBundle`)
//! with deterministic `zeroize` cleanup on drop.

use crate::crypto::SecretKey;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SECRET_MAGIC: &[u8; 5] = b"TMCR1";

/// Decrypted credential payload stored per account inside `account_secrets`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum StoredAccountSecret {
    AppPassword {
        username: String,
        password: String,
    },
    OAuth2 {
        username: String,
        access_token: String,
        refresh_token: String,
        expires_at_ms: i64,
        issued_at_ms: i64,
        testing_mode: bool,
    },
}

impl std::fmt::Debug for StoredAccountSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoredAccountSecret::AppPassword { .. } => {
                f.write_str("StoredAccountSecret::AppPassword([REDACTED])")
            }
            StoredAccountSecret::OAuth2 {
                expires_at_ms,
                testing_mode,
                ..
            } => f
                .debug_struct("StoredAccountSecret::OAuth2")
                .field("expires_at_ms", expires_at_ms)
                .field("testing_mode", testing_mode)
                .finish_non_exhaustive(),
        }
    }
}

/// Encrypted secret envelope saved in SQLCipher `account_secrets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSecretRecord {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

fn secret_aad(account_id: &str) -> Vec<u8> {
    format!("tmail:secret:v1:{account_id}").into_bytes()
}

/// Encrypts arbitrary secret bytes under `oauth_key` with caller-supplied AAD context.
pub fn seal_raw_secret(
    oauth_key: &SecretKey,
    aad_bytes: &[u8],
    plaintext: &[u8],
) -> Result<SealedSecretRecord, String> {
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("CSPRNG nonce failed: {e}"))?;
    let cipher = ChaCha20Poly1305::new(oauth_key.as_bytes().into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut framed = Zeroizing::new(Vec::with_capacity(SECRET_MAGIC.len() + plaintext.len()));
    framed.extend_from_slice(SECRET_MAGIC);
    framed.extend_from_slice(plaintext);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: framed.as_slice(),
                aad: aad_bytes,
            },
        )
        .map_err(|_| "AEAD encrypt secret failed".to_owned())?;
    Ok(SealedSecretRecord {
        nonce: nonce_bytes.to_vec(),
        ciphertext,
    })
}

/// Decrypts arbitrary secret bytes sealed with [`seal_raw_secret`], verifying AAD.
pub fn open_raw_secret(
    oauth_key: &SecretKey,
    aad_bytes: &[u8],
    sealed: &SealedSecretRecord,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if sealed.nonce.len() != 12 {
        return Err(format!("invalid secret nonce length: {}", sealed.nonce.len()));
    }
    let cipher = ChaCha20Poly1305::new(oauth_key.as_bytes().into());
    let nonce = Nonce::from_slice(&sealed.nonce);
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: sealed.ciphertext.as_slice(),
                    aad: aad_bytes,
                },
            )
            .map_err(|_| "AEAD authentication failed".to_owned())?,
    );
    if !plain.starts_with(SECRET_MAGIC) {
        return Err("secret magic mismatch".to_owned());
    }
    Ok(Zeroizing::new(plain[SECRET_MAGIC.len()..].to_vec()))
}

/// Encrypts an account credential under `DerivedKeyBundle::oauth_key`.
pub fn seal_account_secret(
    oauth_key: &SecretKey,
    account_id: &str,
    secret: &StoredAccountSecret,
) -> Result<SealedSecretRecord, String> {
    let json_bytes = Zeroizing::new(
        serde_json::to_vec(secret).map_err(|e| format!("serialize account secret failed: {e}"))?,
    );
    let aad = secret_aad(account_id);
    seal_raw_secret(oauth_key, &aad, json_bytes.as_slice())
}

/// Decrypts an account credential using `DerivedKeyBundle::oauth_key` and verifies AAD.
pub fn open_account_secret(
    oauth_key: &SecretKey,
    account_id: &str,
    sealed: &SealedSecretRecord,
) -> Result<StoredAccountSecret, String> {
    let aad = secret_aad(account_id);
    let plain = open_raw_secret(oauth_key, &aad, sealed)?;
    serde_json::from_slice::<StoredAccountSecret>(&plain)
        .map_err(|e| format!("decode account secret failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_secret_roundtrip_redacts_debug_and_binds_account_aad() {
        let key = SecretKey::random().unwrap();
        let secret = StoredAccountSecret::OAuth2 {
            username: "alice@example.invalid".to_owned(),
            access_token: "ya29.super-secret-access".to_owned(),
            refresh_token: "1//super-secret-refresh".to_owned(),
            expires_at_ms: 1_900_000_000_000,
            issued_at_ms: 1_899_996_400_000,
            testing_mode: true,
        };
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("super-secret"));

        let sealed = seal_account_secret(&key, "acct-1", &secret).expect("seal");
        let opened = open_account_secret(&key, "acct-1", &sealed).expect("open");
        match &opened {
            StoredAccountSecret::OAuth2 { refresh_token, testing_mode, .. } => {
                assert_eq!(refresh_token, "1//super-secret-refresh");
                assert!(*testing_mode);
            }
            _ => panic!("expected OAuth2 variant"),
        }

        assert!(open_account_secret(&key, "acct-2", &sealed).is_err());
        let wrong_key = SecretKey::random().unwrap();
        assert!(open_account_secret(&wrong_key, "acct-1", &sealed).is_err());
    }
}
