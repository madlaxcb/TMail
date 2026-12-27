//! HKDF key separation, `zeroize` key containers, Argon2id KDF, and
//! strictly mutually exclusive OS-keyring vs master-password management.

use crate::KeyringMode;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use mail_platform::keyring::{KeyringLoad, OsKeyringBackend};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use std::path::{Path, PathBuf};
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEYRING_SERVICE: &str = "tmail.vault.v1";
pub const KEYRING_ACCOUNT: &str = "master-key";
const VAULT_META_FILE: &str = "vault_meta.json";
const ENVELOPE_WRAP_AAD: &[u8] = b"tmail-vault-wrap-v2";

/// 256-bit key container zeroed deterministically on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, String> {
        let arr: [u8; 32] = slice
            .try_into()
            .map_err(|_| format!("expected 32-byte key, got {} bytes", slice.len()))?;
        Ok(Self(arr))
    }

    pub fn random() -> Result<Self, String> {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).map_err(|e| format!("CSPRNG failed: {e}"))?;
        Ok(Self(buf))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the key as lowercase hex inside a zeroizing buffer (for `PRAGMA key`).
    pub fn to_hex_zeroizing(&self) -> Zeroizing<String> {
        let mut s = String::with_capacity(64);
        for b in &self.0 {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        Zeroizing::new(s)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Strictly separated domain subkeys derived via HKDF-SHA256 from one master key.
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeyBundle {
    pub master_key: SecretKey,
    pub db_key: SecretKey,
    pub blob_key: SecretKey,
    pub blob_db_key: SecretKey,
    pub oauth_key: SecretKey,
}

impl DerivedKeyBundle {
    pub fn derive_from(master: &SecretKey) -> Result<Self, String> {
        let hk = Hkdf::<Sha256>::new(Some(b"tmail-vault-salt-v1"), master.as_bytes());
        let expand = |info: &[u8]| -> Result<SecretKey, String> {
            let mut out = [0u8; 32];
            hk.expand(info, &mut out)
                .map_err(|_| "HKDF expansion failed".to_owned())?;
            Ok(SecretKey(out))
        };
        Ok(Self {
            master_key: master.clone(),
            db_key: expand(b"tmail-sqlcipher-db-v1")?,
            blob_key: expand(b"tmail-aead-blob-v1")?,
            blob_db_key: expand(b"tmail-sqlcipher-blobdb-v1")?,
            oauth_key: expand(b"tmail-oauth-token-v1")?,
        })
    }
}

/// Public posture summary of `vault_meta.json` and OS keyring availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultMetaStatus {
    pub mode: KeyringMode,
    pub user_configured: bool,
    pub envelope_wrapped: bool,
    pub os_keyring_available: bool,
}

/// Tunable Argon2id KDF parameters stored alongside the salt (never secrets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultMeta {
    mode: String,
    salt_hex: Option<String>,
    argon2: Argon2Params,
    #[serde(default)]
    user_configured: bool,
    #[serde(default)]
    wrapped_master_key_hex: Option<String>,
    #[serde(default)]
    wrap_nonce_hex: Option<String>,
}

/// Coordinates unlocking between OS Keyring (`DPAPI`/`oo7`) and `Argon2id` master password.
pub struct KeyVault<B: OsKeyringBackend> {
    backend: B,
}

impl<B: OsKeyringBackend> KeyVault<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    fn meta_path(data_dir: &Path) -> PathBuf {
        data_dir.join(VAULT_META_FILE)
    }

    fn read_meta(data_dir: &Path) -> Result<Option<VaultMeta>, String> {
        let path = Self::meta_path(data_dir);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("read {} failed: {e}", path.display()))?;
        let parsed: VaultMeta =
            serde_json::from_str(&raw).map_err(|e| format!("parse vault_meta failed: {e}"))?;
        Ok(Some(parsed))
    }

    fn write_meta(data_dir: &Path, meta: &VaultMeta) -> Result<(), String> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("create vault dir {} failed: {e}", data_dir.display()))?;
        let path = Self::meta_path(data_dir);
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(meta).map_err(|e| format!("encode vault_meta: {e}"))?;
        std::fs::write(&tmp, &data).map_err(|e| format!("write vault_meta tmp: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &path).map_err(|e| format!("rename vault_meta: {e}"))?;
        Ok(())
    }

    /// Inspects current mode (`MasterPasswordArgon2id` if configured or OS keyring unavailable).
    pub fn active_mode(&self, data_dir: &Path) -> Result<KeyringMode, String> {
        if let Some(meta) = Self::read_meta(data_dir)? {
            if meta.mode == "master_password_argon2id" {
                return Ok(KeyringMode::MasterPasswordArgon2id);
            }
        }
        if self.backend.is_available() {
            Ok(KeyringMode::OsKeyring)
        } else {
            Ok(KeyringMode::MasterPasswordArgon2id)
        }
    }

    /// Inspects `vault_meta.json` and backend status without prompting or modifying secrets.
    pub fn inspect_status(&self, data_dir: &Path) -> Result<VaultMetaStatus, String> {
        let meta = Self::read_meta(data_dir)?;
        let os_keyring_available = self.backend.is_available();
        let mode = match meta.as_ref() {
            Some(m) if m.mode == "master_password_argon2id" => KeyringMode::MasterPasswordArgon2id,
            _ if os_keyring_available => KeyringMode::OsKeyring,
            _ => KeyringMode::MasterPasswordArgon2id,
        };
        let (user_configured, envelope_wrapped) = match meta {
            Some(m) => (
                m.mode == "master_password_argon2id" && m.user_configured,
                m.wrapped_master_key_hex.is_some() && m.wrap_nonce_hex.is_some(),
            ),
            None => (false, false),
        };
        Ok(VaultMetaStatus {
            mode,
            user_configured,
            envelope_wrapped,
            os_keyring_available,
        })
    }

    /// Unlocks (or initializes) using the OS Keyring; refuses if master-password mode is active.
    pub fn unlock_or_init_os_keyring(&self, data_dir: &Path) -> Result<DerivedKeyBundle, String> {
        if let Some(meta) = Self::read_meta(data_dir)? {
            if meta.mode == "master_password_argon2id" {
                return Err(
                    "master-password mode active; OS keyring auto-unlock is forbidden".to_owned(),
                );
            }
        }

        let master = match self.backend.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT) {
            KeyringLoad::Found(bytes) => SecretKey::from_slice(&bytes)?,
            KeyringLoad::NotFound => {
                let fresh = SecretKey::random()?;
                self.backend
                    .store_secret(KEYRING_SERVICE, KEYRING_ACCOUNT, fresh.as_bytes())?;
                Self::write_meta(
                    data_dir,
                    &VaultMeta {
                        mode: "os_keyring".to_owned(),
                        salt_hex: None,
                        argon2: Argon2Params::default(),
                        user_configured: false,
                        wrapped_master_key_hex: None,
                        wrap_nonce_hex: None,
                    },
                )?;
                fresh
            }
            KeyringLoad::Unavailable(reason) => {
                return Err(format!("OS keyring unavailable: {reason}"));
            }
        };
        DerivedKeyBundle::derive_from(&master)
    }

    /// Enables strict master-password mode: purges any OS keyring secret FIRST,
    /// verifies mutual exclusion, writes Argon2id salt metadata, and returns derived keys.
    pub fn enable_master_password(
        &self,
        data_dir: &Path,
        password: &str,
        params: Argon2Params,
    ) -> Result<DerivedKeyBundle, String> {
        if password.is_empty() {
            return Err("master password must not be empty".to_owned());
        }

        // Purge OS keyring before switching modes.
        self.backend.delete_secret(KEYRING_SERVICE, KEYRING_ACCOUNT)?;
        let residual = matches!(
            self.backend.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT),
            KeyringLoad::Found(_)
        );
        KeyringMode::assert_mutually_exclusive(residual, KeyringMode::MasterPasswordArgon2id)
            .map_err(|e| e.to_owned())?;

        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| format!("Argon2 salt RNG failed: {e}"))?;
        let salt_hex = hex_encode(&salt);

        Self::write_meta(
            data_dir,
            &VaultMeta {
                mode: "master_password_argon2id".to_owned(),
                salt_hex: Some(salt_hex),
                argon2: params,
                user_configured: false,
                wrapped_master_key_hex: None,
                wrap_nonce_hex: None,
            },
        )?;

        let master = derive_argon2_master(password.as_bytes(), &salt, params)?;
        DerivedKeyBundle::derive_from(&master)
    }

    /// Wraps `existing_master` using an Argon2id KEK + ChaCha20Poly1305 AEAD envelope,
    /// verifies round-trip unwrap in memory, purges any OS keyring secret, and atomically
    /// writes `vault_meta.json` (`user_configured = true`). Zero DB/blob rewrite needed.
    pub fn wrap_and_enable_master_password(
        &self,
        data_dir: &Path,
        existing_master: &SecretKey,
        new_password: &str,
        params: Argon2Params,
    ) -> Result<DerivedKeyBundle, String> {
        if new_password.chars().count() < 8 {
            return Err("Master password must be at least 8 characters".to_owned());
        }

        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| format!("Argon2 salt RNG failed: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|e| format!("Envelope nonce RNG failed: {e}"))?;

        let kek = derive_argon2_master(new_password.as_bytes(), &salt, params)?;
        let cipher = ChaCha20Poly1305::new(kek.as_bytes().into());
        let wrapped = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: existing_master.as_bytes(),
                    aad: ENVELOPE_WRAP_AAD,
                },
            )
            .map_err(|_| "AEAD wrap of master key failed".to_owned())?;

        // Verify unwrap immediately before mutating persistent state.
        let check_plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &wrapped,
                        aad: ENVELOPE_WRAP_AAD,
                    },
                )
                .map_err(|_| "Envelope wrap self-check failed".to_owned())?,
        );
        if check_plain.as_slice() != existing_master.as_bytes() {
            return Err("Envelope wrap round-trip mismatch".to_owned());
        }

        // Purge OS keyring strictly before marking master-password mode active.
        self.backend.delete_secret(KEYRING_SERVICE, KEYRING_ACCOUNT)?;
        let residual = matches!(
            self.backend.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT),
            KeyringLoad::Found(_)
        );
        KeyringMode::assert_mutually_exclusive(residual, KeyringMode::MasterPasswordArgon2id)
            .map_err(|e| e.to_owned())?;

        Self::write_meta(
            data_dir,
            &VaultMeta {
                mode: "master_password_argon2id".to_owned(),
                salt_hex: Some(hex_encode(&salt)),
                argon2: params,
                user_configured: true,
                wrapped_master_key_hex: Some(hex_encode(&wrapped)),
                wrap_nonce_hex: Some(hex_encode(&nonce_bytes)),
            },
        )?;

        DerivedKeyBundle::derive_from(existing_master)
    }

    /// Rotates a user-configured (or legacy) master password after verifying `current_password`.
    pub fn rotate_master_password(
        &self,
        data_dir: &Path,
        current_password: &str,
        new_password: &str,
        params: Argon2Params,
    ) -> Result<DerivedKeyBundle, String> {
        let current = self.unlock_with_master_password(data_dir, current_password)?;
        self.wrap_and_enable_master_password(data_dir, &current.master_key, new_password, params)
    }

    /// Switches back from master-password mode to OS keyring storage after verifying
    /// `current_password` and reading back the stored OS keyring secret.
    pub fn switch_to_os_keyring(
        &self,
        data_dir: &Path,
        current_password: &str,
    ) -> Result<DerivedKeyBundle, String> {
        if !self.backend.is_available() {
            return Err("No OS keyring / Secret Service daemon is available on this system".to_owned());
        }
        let current = self.unlock_with_master_password(data_dir, current_password)?;
        self.backend.store_secret(
            KEYRING_SERVICE,
            KEYRING_ACCOUNT,
            current.master_key.as_bytes(),
        )?;
        let verified = match self.backend.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT) {
            KeyringLoad::Found(bytes) => SecretKey::from_slice(&bytes)?,
            KeyringLoad::NotFound => {
                return Err("OS keyring did not persist stored secret".to_owned());
            }
            KeyringLoad::Unavailable(reason) => {
                return Err(format!("OS keyring readback unavailable: {reason}"));
            }
        };
        if verified.as_bytes() != current.master_key.as_bytes() {
            return Err("OS keyring readback verification mismatch".to_owned());
        }

        Self::write_meta(
            data_dir,
            &VaultMeta {
                mode: "os_keyring".to_owned(),
                salt_hex: None,
                argon2: Argon2Params::default(),
                user_configured: false,
                wrapped_master_key_hex: None,
                wrap_nonce_hex: None,
            },
        )?;

        DerivedKeyBundle::derive_from(&current.master_key)
    }

    /// Unlocks an already configured master-password vault after asserting no OS keyring leak.
    pub fn unlock_with_master_password(
        &self,
        data_dir: &Path,
        password: &str,
    ) -> Result<DerivedKeyBundle, String> {
        let meta = Self::read_meta(data_dir)?
            .ok_or_else(|| "vault_meta.json missing; vault not initialized".to_owned())?;
        if meta.mode != "master_password_argon2id" {
            return Err(format!("vault mode `{}` is not master_password_argon2id", meta.mode));
        }

        let residual = matches!(
            self.backend.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT),
            KeyringLoad::Found(_)
        );
        KeyringMode::assert_mutually_exclusive(residual, KeyringMode::MasterPasswordArgon2id)
            .map_err(|e| e.to_owned())?;

        let salt_hex = meta
            .salt_hex
            .as_deref()
            .ok_or_else(|| "missing Argon2id salt in vault_meta.json".to_owned())?;
        let salt = hex_decode_16(salt_hex)?;
        let derived = derive_argon2_master(password.as_bytes(), &salt, meta.argon2)?;

        let master = match (
            meta.wrapped_master_key_hex.as_deref(),
            meta.wrap_nonce_hex.as_deref(),
        ) {
            (Some(wrapped_hex), Some(nonce_hex)) => {
                let wrapped = hex_decode_vec(wrapped_hex)?;
                let nonce_vec = hex_decode_vec(nonce_hex)?;
                if nonce_vec.len() != 12 {
                    return Err("invalid wrap nonce length in vault_meta.json".to_owned());
                }
                let cipher = ChaCha20Poly1305::new(derived.as_bytes().into());
                let plain = Zeroizing::new(
                    cipher
                        .decrypt(
                            Nonce::from_slice(&nonce_vec),
                            Payload {
                                msg: &wrapped,
                                aad: ENVELOPE_WRAP_AAD,
                            },
                        )
                        .map_err(|_| "Incorrect master password or corrupted vault envelope".to_owned())?,
                );
                SecretKey::from_slice(&plain)?
            }
            _ => derived,
        };
        DerivedKeyBundle::derive_from(&master)
    }
}

fn derive_argon2_master(
    password: &[u8],
    salt: &[u8; 16],
    cfg: Argon2Params,
) -> Result<SecretKey, String> {
    let params = Params::new(cfg.m_cost_kib, cfg.t_cost, cfg.p_cost, Some(32))
        .map_err(|e| format!("invalid Argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| format!("Argon2id KDF failed: {e}"))?;
    Ok(SecretKey(out))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode_16(s: &str) -> Result<[u8; 16], String> {
    if s.len() != 32 || !s.is_ascii() {
        return Err("expected 32 ASCII hex chars for 16-byte Argon2 salt".to_owned());
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &s[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| "invalid hex in salt".to_owned())?;
    }
    Ok(out)
}

fn hex_decode_vec(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err("expected even-length ASCII hex string".to_owned());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| "invalid hex byte in vault_meta".to_owned())?;
        out.push(b);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_platform::keyring::MemoryKeyring;

    #[test]
    fn hkdf_derives_three_distinct_domain_keys_and_redacts_debug() {
        let master = SecretKey::from_bytes([7u8; 32]);
        assert_eq!(format!("{master:?}"), "SecretKey([REDACTED])");
        let keys = DerivedKeyBundle::derive_from(&master).expect("hkdf");
        assert_ne!(keys.db_key.as_bytes(), keys.blob_key.as_bytes());
        assert_ne!(keys.blob_key.as_bytes(), keys.oauth_key.as_bytes());
        assert_ne!(keys.db_key.as_bytes(), keys.oauth_key.as_bytes());
    }

    #[test]
    fn switching_to_master_password_purges_os_keyring_and_locks_out_os_unlock() {
        let dir = std::env::temp_dir().join(format!("tmail-vault-test-{}", uuid::Uuid::new_v4()));
        let mem = MemoryKeyring::new(true);
        let vault = KeyVault::new(mem.clone());

        let os_keys = vault.unlock_or_init_os_keyring(&dir).expect("init os keyring");
        assert!(matches!(
            mem.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT),
            KeyringLoad::Found(_)
        ));
        assert_eq!(
            vault.unlock_or_init_os_keyring(&dir).expect("reload").db_key.as_bytes(),
            os_keys.db_key.as_bytes()
        );

        let fast_params = Argon2Params {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let mp_keys = vault
            .enable_master_password(&dir, "correct-horse-battery-staple", fast_params)
            .expect("switch to master password");

        // OS keyring secret MUST be purged immediately upon enabling master password.
        assert_eq!(
            mem.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT),
            KeyringLoad::NotFound
        );
        assert!(vault.unlock_or_init_os_keyring(&dir).is_err());

        let unlocked = vault
            .unlock_with_master_password(&dir, "correct-horse-battery-staple")
            .expect("unlock with password");
        assert_eq!(unlocked.db_key.as_bytes(), mp_keys.db_key.as_bytes());

        // Envelope wrapping preserves existing DEK/HKDF keys, purges OS keyring, supports rotation,
        // rejects wrong passwords, and can round-trip back to OS keyring when available.
        let dir2 =
            std::env::temp_dir().join(format!("tmail-wrap-test-{}", uuid::Uuid::new_v4()));
        let mem2 = MemoryKeyring::new(true);
        let v2 = KeyVault::new(mem2.clone());
        let init_os = v2.unlock_or_init_os_keyring(&dir2).expect("init os");
        assert!(!v2.inspect_status(&dir2).unwrap().user_configured);
        assert!(v2
            .wrap_and_enable_master_password(&dir2, &init_os.master_key, "short", fast_params)
            .is_err());
        let wrapped = v2
            .wrap_and_enable_master_password(
                &dir2,
                &init_os.master_key,
                "strong-passphrase-1",
                fast_params,
            )
            .expect("wrap enable");
        assert_eq!(wrapped.db_key.as_bytes(), init_os.db_key.as_bytes());
        assert_eq!(wrapped.blob_key.as_bytes(), init_os.blob_key.as_bytes());
        assert_eq!(wrapped.oauth_key.as_bytes(), init_os.oauth_key.as_bytes());
        assert_eq!(
            mem2.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT),
            KeyringLoad::NotFound
        );
        let st = v2.inspect_status(&dir2).unwrap();
        assert!(st.user_configured);
        assert!(st.envelope_wrapped);
        assert!(v2.unlock_with_master_password(&dir2, "wrong-password").is_err());
        let reopened = v2
            .unlock_with_master_password(&dir2, "strong-passphrase-1")
            .expect("reopen wrapped");
        assert_eq!(reopened.db_key.as_bytes(), init_os.db_key.as_bytes());

        let rotated = v2
            .rotate_master_password(
                &dir2,
                "strong-passphrase-1",
                "rotated-passphrase-2",
                fast_params,
            )
            .expect("rotate password");
        assert_eq!(rotated.db_key.as_bytes(), init_os.db_key.as_bytes());
        assert!(v2
            .unlock_with_master_password(&dir2, "strong-passphrase-1")
            .is_err());
        assert!(v2
            .unlock_with_master_password(&dir2, "rotated-passphrase-2")
            .is_ok());

        let back = v2
            .switch_to_os_keyring(&dir2, "rotated-passphrase-2")
            .expect("switch back to os keyring");
        assert_eq!(back.db_key.as_bytes(), init_os.db_key.as_bytes());
        assert!(!v2.inspect_status(&dir2).unwrap().user_configured);
        assert!(matches!(
            mem2.load_secret(KEYRING_SERVICE, KEYRING_ACCOUNT),
            KeyringLoad::Found(_)
        ));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn hex_decode_rejects_multibyte_non_ascii_without_panic() {
        assert!(hex_decode_16(&"é".repeat(16)).is_err());
        assert!(hex_decode_vec("a中").is_err());
        assert!(hex_decode_vec("中a").is_err());
        assert_eq!(hex_decode_vec("deadbeef").unwrap(), vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }
}
