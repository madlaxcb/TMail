//! Cross-platform OS keyring abstraction (`Windows DPAPI` / `Linux oo7`) plus
//! deterministic in-memory test double for mutually exclusive key management.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Outcome of loading a secret from the OS keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringLoad {
    Found(Vec<u8>),
    NotFound,
    Unavailable(String),
}

/// Abstract OS credential backend consumed by `mail-storage::KeyVault`.
pub trait OsKeyringBackend: Send + Sync {
    fn is_available(&self) -> bool;
    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), String>;
    fn load_secret(&self, service: &str, account: &str) -> KeyringLoad;
    fn delete_secret(&self, service: &str, account: &str) -> Result<(), String>;
}

/// Production OS keyring backed by DPAPI (Windows) or `oo7` Secret Service (Linux).
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformKeyring;

impl OsKeyringBackend for PlatformKeyring {
    fn is_available(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            true
        }
        #[cfg(target_os = "linux")]
        {
            pollster::block_on(async { oo7::Keyring::new().await.is_ok() })
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            false
        }
    }

    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            let path = windows_dpapi_path(service, account)?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create DPAPI dir failed: {e}"))?;
            }
            let blob = crate::windows::dpapi_protect(secret)?;
            let tmp = path.with_extension("dpapi.tmp");
            std::fs::write(&tmp, &blob).map_err(|e| format!("write DPAPI tmp failed: {e}"))?;
            std::fs::rename(&tmp, &path).map_err(|e| format!("rename DPAPI blob failed: {e}"))?;
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let attrs = [("service", service), ("account", account)];
            pollster::block_on(async {
                let kr = oo7::Keyring::new()
                    .await
                    .map_err(|e| format!("oo7 keyring open failed: {e}"))?;
                let _ = kr.unlock().await;
                kr.create_item(
                    &format!("{service}:{account}"),
                    &attrs,
                    oo7::Secret::blob(secret),
                    true,
                )
                .await
                .map_err(|e| format!("oo7 create_item failed: {e}"))
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (service, account, secret);
            Err("OS keyring unsupported on this platform".to_owned())
        }
    }

    fn load_secret(&self, service: &str, account: &str) -> KeyringLoad {
        #[cfg(target_os = "windows")]
        {
            let path = match windows_dpapi_path(service, account) {
                Ok(p) => p,
                Err(e) => return KeyringLoad::Unavailable(e),
            };
            if !path.exists() {
                return KeyringLoad::NotFound;
            }
            let blob = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => return KeyringLoad::Unavailable(format!("read DPAPI failed: {e}")),
            };
            match crate::windows::dpapi_unprotect(&blob) {
                Ok(plain) => KeyringLoad::Found(plain),
                Err(e) => KeyringLoad::Unavailable(e),
            }
        }
        #[cfg(target_os = "linux")]
        {
            let attrs = [("service", service), ("account", account)];
            pollster::block_on(async {
                let kr = match oo7::Keyring::new().await {
                    Ok(k) => k,
                    Err(e) => return KeyringLoad::Unavailable(format!("oo7 unavailable: {e}")),
                };
                let _ = kr.unlock().await;
                match kr.search_items(&attrs).await {
                    Ok(items) => match items.first() {
                        Some(item) => match item.secret().await {
                            Ok(sec) => KeyringLoad::Found(sec.as_bytes().to_vec()),
                            Err(e) => KeyringLoad::Unavailable(format!("oo7 secret read: {e}")),
                        },
                        None => KeyringLoad::NotFound,
                    },
                    Err(e) => KeyringLoad::Unavailable(format!("oo7 search_items failed: {e}")),
                }
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (service, account);
            KeyringLoad::Unavailable("OS keyring unsupported on this platform".to_owned())
        }
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            let path = windows_dpapi_path(service, account)?;
            if path.exists() {
                if let Ok(meta) = std::fs::metadata(&path) {
                    let zeros = vec![0u8; meta.len() as usize];
                    let _ = std::fs::write(&path, zeros);
                }
                std::fs::remove_file(&path)
                    .map_err(|e| format!("remove DPAPI secret failed: {e}"))?;
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let attrs = [("service", service), ("account", account)];
            pollster::block_on(async {
                let kr = oo7::Keyring::new()
                    .await
                    .map_err(|e| format!("oo7 keyring open failed: {e}"))?;
                let _ = kr.unlock().await;
                kr.delete(&attrs)
                    .await
                    .map_err(|e| format!("oo7 delete failed: {e}"))
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (service, account);
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_dpapi_path(service: &str, account: &str) -> Result<std::path::PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA unavailable for DPAPI vault".to_owned())?;
    let sanitize = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect()
    };
    Ok(base
        .join("Tmail")
        .join("keyring")
        .join(format!("{}-{}.dpapi", sanitize(service), sanitize(account))))
}

type KeyringEntries = Arc<Mutex<HashMap<(String, String), Vec<u8>>>>;

/// Deterministic in-memory keyring for offline unit tests (never persisted).
#[derive(Debug, Clone)]
pub struct MemoryKeyring {
    available: bool,
    entries: KeyringEntries,
}

impl MemoryKeyring {
    pub fn new(available: bool) -> Self {
        Self {
            available,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl OsKeyringBackend for MemoryKeyring {
    fn is_available(&self) -> bool {
        self.available
    }

    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
        if !self.available {
            return Err("memory keyring unavailable".to_owned());
        }
        self.entries
            .lock()
            .expect("keyring lock")
            .insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }

    fn load_secret(&self, service: &str, account: &str) -> KeyringLoad {
        if !self.available {
            return KeyringLoad::Unavailable("memory keyring unavailable".to_owned());
        }
        match self
            .entries
            .lock()
            .expect("keyring lock")
            .get(&(service.to_owned(), account.to_owned()))
        {
            Some(v) => KeyringLoad::Found(v.clone()),
            None => KeyringLoad::NotFound,
        }
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), String> {
        if !self.available {
            return Ok(());
        }
        self.entries
            .lock()
            .expect("keyring lock")
            .remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}
