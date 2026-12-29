//! Non-sensitive bootstrap configuration (`bootstrap.json`), pre-vault atomic
//! restore/reset operations, and cross-platform folder opening.
//!
//! Security invariant: `bootstrap.json` NEVER stores plaintext keys, passwords,
//! or tokens. Secrets for restored vaults are written directly to the OS keyring
//! (or remain envelope-wrapped inside `vault_meta.json`).

use crate::keyring::OsKeyringBackend;
use mail_core::app_log::{DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_RETENTION_DAYS, LogConfig, LogLevel};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const BOOTSTRAP_SCHEMA_VERSION: u32 = 1;
const BOOTSTRAP_FILE_NAME: &str = "bootstrap.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRestoreOp {
    pub staged_dir: String,
    pub target_data_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingResetOp {
    pub target_data_dir: String,
    pub clear_keyring: bool,
    pub clear_logs: bool,
    pub reset_custom_dir: bool,
}

fn default_schema_version() -> u32 {
    BOOTSTRAP_SCHEMA_VERSION
}

fn default_log_level() -> String {
    "info".to_owned()
}

fn default_log_retention() -> u16 {
    DEFAULT_LOG_RETENTION_DAYS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub custom_data_dir: Option<String>,
    /// Application file logging is **OFF by default**.
    #[serde(default)]
    pub log_enabled: bool,
    #[serde(default)]
    pub custom_log_dir: Option<String>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_log_retention")]
    pub log_retention_days: u16,
    #[serde(default)]
    pub pending_restore: Option<PendingRestoreOp>,
    #[serde(default)]
    pub pending_reset: Option<PendingResetOp>,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            schema_version: BOOTSTRAP_SCHEMA_VERSION,
            custom_data_dir: None,
            log_enabled: false,
            custom_log_dir: None,
            log_level: default_log_level(),
            log_retention_days: default_log_retention(),
            pending_restore: None,
            pending_reset: None,
        }
    }
}

/// Returns the fixed OS location of `bootstrap.json` (outside any user-customizable data dir).
pub fn bootstrap_config_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("Tmail").join(BOOTSTRAP_FILE_NAME);
        }
        if let Some(roaming) = std::env::var_os("APPDATA") {
            return PathBuf::from(roaming).join("Tmail").join(BOOTSTRAP_FILE_NAME);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("tmail").join(BOOTSTRAP_FILE_NAME);
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".config")
                .join("tmail")
                .join(BOOTSTRAP_FILE_NAME);
        }
    }
    std::env::temp_dir().join("tmail-bootstrap").join(BOOTSTRAP_FILE_NAME)
}

/// Default persistent log directory when `custom_log_dir` is unset.
pub fn default_log_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("Tmail").join("logs");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("tmail").join("logs");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("tmail")
                .join("logs");
        }
    }
    std::env::temp_dir().join("tmail-logs")
}

/// Resolves the effective log directory from `BootstrapConfig`.
pub fn resolve_log_dir(cfg: &BootstrapConfig) -> PathBuf {
    cfg.custom_log_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_log_dir)
}

/// Builds a `mail_core::app_log::LogConfig` from `BootstrapConfig`.
pub fn to_app_log_config(cfg: &BootstrapConfig) -> LogConfig {
    LogConfig {
        enabled: cfg.log_enabled,
        log_dir: resolve_log_dir(cfg),
        level: LogLevel::parse_str(&cfg.log_level),
        max_file_bytes: DEFAULT_LOG_MAX_BYTES,
        retention_days: cfg.log_retention_days.max(1),
    }
}

pub fn load_bootstrap_config() -> BootstrapConfig {
    load_bootstrap_config_from(&bootstrap_config_path())
}

pub fn load_bootstrap_config_from(path: &Path) -> BootstrapConfig {
    let Ok(raw) = fs::read_to_string(path) else {
        return BootstrapConfig::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_bootstrap_config(cfg: &BootstrapConfig) -> Result<(), String> {
    save_bootstrap_config_to(&bootstrap_config_path(), cfg)
}

pub fn save_bootstrap_config_to(path: &Path, cfg: &BootstrapConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create bootstrap dir `{}` failed: {e}", parent.display()))?;
    }
    let json = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("serialize bootstrap config failed: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &json).map_err(|e| format!("write bootstrap tmp failed: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("replace bootstrap config failed: {e}"))?;
    Ok(())
}

/// Executes any queued `pending_reset` or `pending_restore` before SQLCipher opens any handle.
/// Returns a human-readable summary if an operation ran.
pub fn apply_pending_bootstrap_ops<B: OsKeyringBackend>(
    backend: &B,
    keyring_service: &str,
    keyring_account: &str,
) -> Result<Option<String>, String> {
    apply_pending_bootstrap_ops_at(
        &bootstrap_config_path(),
        backend,
        keyring_service,
        keyring_account,
    )
}

pub fn apply_pending_bootstrap_ops_at<B: OsKeyringBackend>(
    cfg_path: &Path,
    backend: &B,
    keyring_service: &str,
    keyring_account: &str,
) -> Result<Option<String>, String> {
    let mut cfg = load_bootstrap_config_from(cfg_path);

    if let Some(reset) = cfg.pending_reset.take() {
        let target = PathBuf::from(&reset.target_data_dir);
        if target.exists() {
            fs::remove_dir_all(&target).map_err(|e| {
                format!("factory reset failed removing `{}`: {e}", target.display())
            })?;
        }
        if reset.clear_keyring {
            let _ = backend.delete_secret(keyring_service, keyring_account);
        }
        if reset.clear_logs {
            let log_dir = resolve_log_dir(&cfg);
            let _ = mail_core::app_log::clear_log_files(&log_dir);
        }
        if reset.reset_custom_dir {
            cfg.custom_data_dir = None;
        }
        save_bootstrap_config_to(cfg_path, &cfg)?;
        return Ok(Some(format!(
            "Factory reset completed for `{}`",
            target.display()
        )));
    }

    if let Some(restore) = cfg.pending_restore.take() {
        let staged = PathBuf::from(&restore.staged_dir);
        let target = PathBuf::from(&restore.target_data_dir);
        if !staged.is_dir() {
            save_bootstrap_config_to(cfg_path, &cfg)?;
            return Err(format!(
                "staged restore directory missing: `{}`",
                staged.display()
            ));
        }
        let backup_old = target.with_file_name(format!(
            "{}.pre-restore",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("data")
        ));
        if backup_old.exists() {
            let _ = fs::remove_dir_all(&backup_old);
        }
        if target.exists() {
            fs::rename(&target, &backup_old).map_err(|e| {
                format!("move existing data dir aside failed: {e}")
            })?;
        }
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::rename(&staged, &target) {
            // Roll back original directory on rename failure.
            if backup_old.exists() && !target.exists() {
                let _ = fs::rename(&backup_old, &target);
            }
            save_bootstrap_config_to(cfg_path, &cfg)?;
            return Err(format!("activate restored data dir failed: {e}"));
        }
        // Clean previous safety copy once activation succeeds.
        if backup_old.exists() {
            let _ = fs::remove_dir_all(&backup_old);
        }
        save_bootstrap_config_to(cfg_path, &cfg)?;
        return Ok(Some(format!(
            "Restored vault activated at `{}`",
            target.display()
        )));
    }

    Ok(None)
}

/// Opens a directory path in the native OS file manager without invoking a shell.
pub fn open_folder_in_file_manager(path: &Path) -> Result<(), String> {
    let target = if path.exists() {
        path.to_path_buf()
    } else {
        fs::create_dir_all(path)
            .map_err(|e| format!("create dir `{}` failed: {e}", path.display()))?;
        path.to_path_buf()
    };
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer.exe")
            .arg(&target)
            .spawn()
            .map_err(|e| format!("open Explorer failed: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&target)
            .spawn()
            .map_err(|e| format!("open file manager failed: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = target;
        Err("opening folders is unsupported on this OS".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::{KeyringLoad, MemoryKeyring};

    #[test]
    fn bootstrap_defaults_to_logging_off_and_executes_reset_and_restore() {
        let root = std::env::temp_dir().join(format!(
            "tmail-boot-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg_path = root.join("bootstrap.json");
        let data_dir = root.join("data");
        let staged_dir = root.join("staged");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&staged_dir).unwrap();
        fs::write(data_dir.join("old.txt"), b"old").unwrap();
        fs::write(staged_dir.join("restored.txt"), b"new").unwrap();

        let def = load_bootstrap_config_from(&cfg_path);
        assert!(!def.log_enabled);
        assert!(def.custom_data_dir.is_none());

        let kr = MemoryKeyring::new(true);
        kr.store_secret("svc", "acct", b"secret-key").unwrap();

        // 1) Pending restore atomically swaps staged_dir -> data_dir.
        let mut cfg = def;
        cfg.pending_restore = Some(PendingRestoreOp {
            staged_dir: staged_dir.to_string_lossy().into_owned(),
            target_data_dir: data_dir.to_string_lossy().into_owned(),
        });
        save_bootstrap_config_to(&cfg_path, &cfg).unwrap();
        let note = apply_pending_bootstrap_ops_at(&cfg_path, &kr, "svc", "acct").unwrap();
        assert!(note.is_some());
        assert!(data_dir.join("restored.txt").is_file());
        assert!(!data_dir.join("old.txt").exists());
        assert!(!staged_dir.exists());
        assert!(load_bootstrap_config_from(&cfg_path).pending_restore.is_none());

        // 2) Pending reset wipes data_dir and deletes keyring secret.
        let mut cfg2 = load_bootstrap_config_from(&cfg_path);
        cfg2.custom_data_dir = Some(data_dir.to_string_lossy().into_owned());
        cfg2.pending_reset = Some(PendingResetOp {
            target_data_dir: data_dir.to_string_lossy().into_owned(),
            clear_keyring: true,
            clear_logs: false,
            reset_custom_dir: true,
        });
        save_bootstrap_config_to(&cfg_path, &cfg2).unwrap();
        let note2 = apply_pending_bootstrap_ops_at(&cfg_path, &kr, "svc", "acct").unwrap();
        assert!(note2.is_some());
        assert!(!data_dir.exists());
        assert_eq!(kr.load_secret("svc", "acct"), KeyringLoad::NotFound);
        let reloaded = load_bootstrap_config_from(&cfg_path);
        assert!(reloaded.custom_data_dir.is_none());
        assert!(reloaded.pending_reset.is_none());

        let _ = fs::remove_dir_all(&root);
    }
}
