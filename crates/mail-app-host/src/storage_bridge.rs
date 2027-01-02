//! Bridges `TmailShell` to `mail-storage` (SQLCipher 4 + contentless FTS5 +
//! ChaCha20Poly1305 AEAD blob store + KeyVault) with zero plaintext leakage.

use crate::fixtures::{SeedMessage, seed_accounts, seed_folders, seed_messages};
use mail_core::domain::{
    AccountEndpointRecord, AccountIdentityRecord, AccountRecord, AppSettingsRecord,
    AttachmentRecord, AuthMode, BulkSyncRunStatus, CalendarEventRecord, ComposeBodyMode,
    ContactRecord, DraftAttachmentEntry, DraftRecord, FolderRecord, FolderSyncStateRecord,
    FullSyncBodyPolicy, JmapEndpointRecord, MailFilterActionKind, MailFilterRuleRecord,
    MessageListItem, MessageListQuerySpec, MessageRecord, MimePartSummary, MimePlanV1,
    OutboundQueueRecord,
    PendingAction, PendingActionKind, PgpKeyRecord, QuarantineEntry, RecurrenceKind,
    RemoteWhitelistRule, SmimeCertRecord, SpamModelStats, SpamRuleKind, SpamRuleRecord,
    SyncCursorRecord, SyncFailureRecord, TaskFilter, TaskPriority, TaskRecord, TaskStatus, TlsMode,
    mail_filter_rule_matches, parse_and_validate_aliases,
};
use mail_core::ipc::AttachmentMeta;
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::policy::EnterprisePolicy;
use mail_core::presentation::{AccountSyncState, FolderKind};
use mail_core::{EgressCategory, ScanState};
use mail_platform::keyring::{KeyringLoad, MemoryKeyring, OsKeyringBackend, PlatformKeyring};
use mail_platform::{
    SandboxAuditReport, dispatch_desktop_notification,
    probe_sandbox_audit, reclaim_idle_heap,
};
use mail_protocol::AnonymousOutboundPolicy;
use mail_protocol::bulk_sync::{BulkSyncControl, run_account_bulk_sync};
use mail_protocol::clamav_installer::{
    CLAMAV_DOWNLOAD_TIMEOUT, ClamAvInstallStageReceipt, FRESHCLAM_TIMEOUT,
    default_clamav_install_dir, detect_system_clamscan, install_portable_clamav_stage1,
    portable_clamscan_binary, portable_freshclam_binary, run_freshclam_update,
};
use mail_protocol::composer::{compile_restricted_markdown_to_email_html, export_safe_eml};
use mail_protocol::dkim::{ManualDkimReport, verify_dkim_with_network};
use mail_protocol::network::{
    NetworkTransportConfig, set_global_network_transport, test_dns_resolution,
    test_proxy_connectivity,
};
use mail_protocol::jmap::{fetch_jmap_raw_blob, parse_jmap_message_meta};
use mail_protocol::minisign::EMBEDDED_RELEASE_PUBKEY;
use mail_protocol::multi_sync::{
    MultiAccountSyncSummary, ensure_jmap_session_discovered,
    sync_jmap_endpoint_incremental,
};
use mail_protocol::oauth2::{LoopbackPkceSession, OAuthProviderConfig};
use mail_protocol::outbound_builder::{OutboundAttachmentInput, OutboundBuildRequest};
use mail_protocol::privacy_proxy::{
    DecodeByteSemaphore, GLOBAL_DECODE_BYTE_BUDGET, RemoteFetchSummary,
    build_composite_whitelist_rule, fetch_remote_images_with_policy, is_url_whitelisted_for_sender,
};
use mail_protocol::send_worker::{
    SendProcessReport, process_due_outbound, queue_outbound_message,
    queue_prebuilt_outbound_message,
};
use mail_protocol::sync_engine::{
    IdleWatchOutcome, backfill_older_window, fetch_message_raw_on_demand,
    manual_server_imap_search, sync_account_window, sync_single_folder_window,
    watch_inbox_idle_once,
};
use mail_protocol::tls::StrictTlsConnector;
use mail_protocol::updater::{
    CURRENT_APP_VERSION, CURRENT_RELEASE_SEQ, UpdateArtifactEntry, UpdateCheckVerdict,
    check_for_updates_https, download_and_verify_artifact_https,
};
use mail_security::attachment_policy::{
    ForensicExportReceipt, ForwardAttachmentDecision, OpenPolicyDecision, evaluate_forward_policy,
    evaluate_open_policy, export_quarantined_forensic,
};
use mail_security::openpgp::{
    DecryptedMailReport, PgpSecretKeyBundle, ProtectedAttachmentInput, ProtectedEmailInput,
    decrypt_and_verify_with_rescan, encrypt_and_sign_pgp_mime, generate_keypair,
    parse_public_key_armor,
};
use mail_security::smime::{
    SmimeSecretKeyBundle, decrypt_and_verify_smime_with_rescan, generate_smime_identity,
    parse_x509_cert_pem, sign_and_encrypt_smime,
};
use mail_security::spam_filter::{SpamAssessment, score_message_spam, tokenize_for_spam};
use mail_security::scanner::{
    AttachmentScanReport, EngineProbeStatus, ScannerConfig, probe_engine_status,
    run_eicar_self_test, scan_attachment_bytes,
};
pub use mail_storage::blob_store::{
    BlobGcStats, BlobKind, BlobStorageStats, EncryptedBlobStore, LegacyMigrationBatchReport,
};
pub use mail_storage::remote_image_cache::{
    DEFAULT_REMOTE_IMAGE_CACHE_MIB, MAX_REMOTE_IMAGE_CACHE_MIB, MIN_REMOTE_IMAGE_CACHE_MIB,
    RemoteImageCacheInput, RemoteImageCacheStats, RemoteImageCacheStore,
};
use mail_storage::credentials::StoredAccountSecret;
use mail_storage::crypto::{Argon2Params, DerivedKeyBundle, KeyVault, SecretKey, VaultMetaStatus};
use mail_storage::db::MailDatabase;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_unique_id(prefix: &str) -> String {
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{seq}", now_epoch_ms())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundProtectionMode {
    None,
    PgpMime,
    Smime,
}

/// Summary emitted after offline import from `.eml`, Thunderbird `.mbox`, or Foxmail `.box`.
#[derive(Debug, Clone, Default)]
pub struct ImportSummary {
    pub total_scanned: usize,
    pub imported: usize,
    pub skipped_duplicates: usize,
    pub failed: usize,
    pub target_account_id: String,
    pub target_folder_id: String,
    pub target_folder_name: String,
    pub errors_sample: Vec<String>,
}

/// Summary emitted after migrating full accounts + passwords + optional mail from Thunderbird.
#[derive(Debug, Clone, Default)]
pub struct ThunderbirdMigrationSummary {
    pub accounts_imported: usize,
    pub accounts_ready_password: usize,
    pub accounts_need_oauth: usize,
    pub accounts_missing_password: usize,
    pub accounts_skipped_pop3: usize,
    pub passwords_decrypted: usize,
    pub messages_imported: usize,
    pub warnings: Vec<String>,
}

/// Active vault unlock posture surfaced in the desktop security status pill.
#[derive(Debug, Clone)]
pub struct VaultPosture {
    pub mode_label: String,
    pub detail: String,
    pub user_master_password: bool,
    pub os_keyring_available: bool,
}

/// Startup gate outcome telling the desktop entrypoint whether user passphrase entry is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStartupState {
    ReadyAutoUnlock,
    NeedsMasterPassword,
}

/// Thread-safe handle to encrypted SQLCipher database + AEAD object store.
#[derive(Clone)]
pub struct LocalMailVault {
    inner: Arc<Mutex<VaultInner>>,
    read_pool: Arc<Mutex<Vec<MailDatabase>>>,
    in_flight_sync_accounts: Arc<Mutex<std::collections::HashSet<String>>>,
    bulk_sync_cancel: Arc<AtomicBool>,
    bulk_sync_pause: Arc<AtomicBool>,
    foreground_yield: Arc<AtomicBool>,
    bulk_sync_active_count: Arc<AtomicUsize>,
    bulk_sync_rev: Arc<AtomicU64>,
    bulk_sync_snapshot: Arc<Mutex<BulkSyncLiveSnapshot>>,
    data_dir: PathBuf,
    db_path: PathBuf,
    blobs_dir: PathBuf,
    master_key: Arc<SecretKey>,
    db_key: Arc<SecretKey>,
    blob_key: Arc<SecretKey>,
    blob_db_key: Arc<SecretKey>,
    oauth_key: Arc<SecretKey>,
    decode_sem: Arc<DecodeByteSemaphore>,
    policy: EnterprisePolicy,
    pub posture: VaultPosture,
}

/// Per-account live progress entry for multi-account background bulk sync.
#[derive(Debug, Clone, Default)]
pub struct AccountBulkSyncProgress {
    pub account_id: String,
    pub status: BulkSyncRunStatus,
    pub active_folder_id: String,
    pub active_folder_label: String,
    pub remote_exists: u32,
    pub synced_headers: u32,
    pub synced_bodies: u32,
    pub headers_complete: bool,
    pub rate_msgs_per_sec: u32,
    pub message: Option<String>,
}

/// Lock-free progress snapshot surfaced to the desktop virtual-list progress bar.
#[derive(Debug, Clone, Default)]
pub struct BulkSyncLiveSnapshot {
    pub active_accounts: usize,
    pub status: BulkSyncRunStatus,
    pub active_folder_id: String,
    pub active_folder_label: String,
    pub remote_exists: u32,
    pub synced_headers: u32,
    pub synced_bodies: u32,
    pub headers_complete: bool,
    pub rate_msgs_per_sec: u32,
    pub message: Option<String>,
    pub progress_rev: u64,
    pub per_account: std::collections::HashMap<String, AccountBulkSyncProgress>,
}

struct ForegroundYieldGuard {
    flag: Arc<AtomicBool>,
}

impl ForegroundYieldGuard {
    fn acquire(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Relaxed);
        Self {
            flag: Arc::clone(flag),
        }
    }
}

impl Drop for ForegroundYieldGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Relaxed);
    }
}

struct SyncAccountGuard {
    set: Arc<Mutex<std::collections::HashSet<String>>>,
    account_id: String,
}

impl SyncAccountGuard {
    fn try_acquire(
        set: &Arc<Mutex<std::collections::HashSet<String>>>,
        account_id: &str,
    ) -> Option<Self> {
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(account_id.to_owned()) {
            Some(Self {
                set: Arc::clone(set),
                account_id: account_id.to_owned(),
            })
        } else {
            None
        }
    }
}

impl Drop for SyncAccountGuard {
    fn drop(&mut self) {
        let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.account_id);
    }
}

struct VaultInner {
    db: MailDatabase,
    blobs: EncryptedBlobStore,
    remote_cache: RemoteImageCacheStore,
}

impl LocalMailVault {
    /// Probes the default vault directory to determine whether a user-configured master
    /// password is required before SQLCipher can be opened.
    pub fn probe_startup_state() -> Result<VaultStartupState, String> {
        let data_dir = resolve_data_dir();
        Self::probe_startup_state_for(&data_dir, PlatformKeyring)
    }

    pub fn probe_startup_state_for<B: OsKeyringBackend>(
        data_dir: &Path,
        backend: B,
    ) -> Result<VaultStartupState, String> {
        let status = KeyVault::new(backend).inspect_status(data_dir)?;
        if status.mode == mail_storage::KeyringMode::MasterPasswordArgon2id
            && status.user_configured
            && std::env::var("TMAIL_MASTER_PASSWORD").is_err()
        {
            Ok(VaultStartupState::NeedsMasterPassword)
        } else {
            Ok(VaultStartupState::ReadyAutoUnlock)
        }
    }

    /// Opens (and seeds on first run) the encrypted local vault.
    /// Uses OS keyring (`DPAPI`/`oo7`) when available, or falls back cleanly to
    /// Argon2id master-password derivation when no OS Secret Service daemon exists.
    /// Fails closed if the user has explicitly locked the vault behind a master password
    /// unless `TMAIL_MASTER_PASSWORD` is supplied.
    pub fn open_default() -> Result<Self, String> {
        let data_dir = resolve_data_dir();
        let platform_kr = PlatformKeyring;
        if Self::probe_startup_state_for(&data_dir, PlatformKeyring)?
            == VaultStartupState::NeedsMasterPassword
        {
            return Err(
                "Vault is locked with user Master Password (unlock via Vault Gate)".to_owned(),
            );
        }
        let env_pw = std::env::var("TMAIL_MASTER_PASSWORD").ok();
        if platform_kr.is_available() {
            Self::open_with_backend(data_dir, platform_kr, env_pw.as_deref())
        } else {
            let pass = env_pw.unwrap_or_else(|| "tmail-local-dev-argon2id-session".to_owned());
            Self::open_with_backend(
                data_dir,
                MemoryKeyring::new(false),
                Some(pass.as_str()),
            )
        }
    }

    /// Unlocks a user master-password-protected vault interactively from the GPUI lock gate.
    pub fn open_with_master_password(password: &str) -> Result<Self, String> {
        let data_dir = resolve_data_dir();
        let platform_kr = PlatformKeyring;
        if platform_kr.is_available() {
            Self::open_with_master_password_for(data_dir, platform_kr, password)
        } else {
            Self::open_with_master_password_for(data_dir, MemoryKeyring::new(false), password)
        }
    }

    pub fn open_with_master_password_for<B: OsKeyringBackend>(
        data_dir: PathBuf,
        backend: B,
        password: &str,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("create vault dir {} failed: {e}", data_dir.display()))?;
        let vault = KeyVault::new(backend);
        let keys = vault.unlock_with_master_password(&data_dir, password)?;
        let status = vault.inspect_status(&data_dir)?;
        let posture = posture_from_status(&status);
        Self::finish_open(data_dir, keys, posture)
    }

    pub fn open_with_backend<B: OsKeyringBackend>(
        data_dir: PathBuf,
        backend: B,
        master_password_fallback: Option<&str>,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("create vault dir {} failed: {e}", data_dir.display()))?;
        let vault = KeyVault::new(backend);
        let (keys, posture) = unlock_keys(&vault, &data_dir, master_password_fallback)?;
        Self::finish_open(data_dir, keys, posture)
    }

    fn finish_open(
        data_dir: PathBuf,
        keys: DerivedKeyBundle,
        posture: VaultPosture,
    ) -> Result<Self, String> {
        let db_path = data_dir.join("tmail.db");
        let blobs_dir = data_dir.join("blobs");
        let db = MailDatabase::open_encrypted(&db_path, &keys.db_key)?;
        let blobs = EncryptedBlobStore::new_tiered(
            &blobs_dir,
            SecretKey::from_bytes(*keys.blob_key.as_bytes()),
            SecretKey::from_bytes(*keys.blob_db_key.as_bytes()),
        )?;
        let remote_cache = RemoteImageCacheStore::open(
            &data_dir.join("remote_image_cache"),
            &keys.master_key,
        )?;
        let master_key = Arc::new(SecretKey::from_bytes(*keys.master_key.as_bytes()));
        let db_key = Arc::new(SecretKey::from_bytes(*keys.db_key.as_bytes()));
        let blob_key = Arc::new(SecretKey::from_bytes(*keys.blob_key.as_bytes()));
        let blob_db_key = Arc::new(SecretKey::from_bytes(*keys.blob_db_key.as_bytes()));
        let oauth_key = Arc::new(SecretKey::from_bytes(*keys.oauth_key.as_bytes()));

        if db.list_accounts()?.is_empty() && !db.is_vault_initialized()? {
            seed_initial_mailbox(&db, &blobs)?;
            db.mark_vault_initialized()?;
        }
        if !db.has_app_flag("header_repair_v258").unwrap_or(false)
            && db
                .repair_encoded_headers(mail_protocol::imap_wire::decode_rfc2047_words)
                .is_ok()
        {
            let _ = db.set_app_flag("header_repair_v258");
        }
        let policy = EnterprisePolicy::load_for_data_dir(&data_dir);

        // Lazy-initialize WAL read-only SQLCipher connections on first concurrent background read
        // so opening the vault adds zero startup latency and zero idle file handles.
        let read_pool = Arc::new(Mutex::new(Vec::with_capacity(3)));

        let self_val = Self {
            inner: Arc::new(Mutex::new(VaultInner {
                db,
                blobs,
                remote_cache,
            })),
            read_pool,
            in_flight_sync_accounts: Arc::new(Mutex::new(std::collections::HashSet::new())),
            bulk_sync_cancel: Arc::new(AtomicBool::new(false)),
            bulk_sync_pause: Arc::new(AtomicBool::new(false)),
            foreground_yield: Arc::new(AtomicBool::new(false)),
            bulk_sync_active_count: Arc::new(AtomicUsize::new(0)),
            bulk_sync_rev: Arc::new(AtomicU64::new(0)),
            bulk_sync_snapshot: Arc::new(Mutex::new(BulkSyncLiveSnapshot::default())),
            data_dir,
            db_path,
            blobs_dir,
            master_key,
            db_key,
            blob_key,
            blob_db_key,
            oauth_key,
            decode_sem: Arc::new(DecodeByteSemaphore::new(GLOBAL_DECODE_BYTE_BUDGET)),
            policy,
            posture,
        };
        let transport = self_val.load_network_transport_config();
        set_global_network_transport(transport);
        Ok(self_val)
    }

    /// Enables or rotates an Argon2id master-password envelope around the active DEK,
    /// atomically purging any OS keyring secret and preserving all existing SQLCipher / Blob data.
    pub fn enable_or_rotate_master_password(
        &mut self,
        current_password: Option<&str>,
        new_password: &str,
    ) -> Result<VaultPosture, String> {
        let platform_kr = PlatformKeyring;
        if platform_kr.is_available() {
            self.enable_or_rotate_master_password_with_backend(
                platform_kr,
                current_password,
                new_password,
                Argon2Params::default(),
            )
        } else {
            self.enable_or_rotate_master_password_with_backend(
                MemoryKeyring::new(false),
                current_password,
                new_password,
                Argon2Params::default(),
            )
        }
    }

    pub fn enable_or_rotate_master_password_with_backend<B: OsKeyringBackend>(
        &mut self,
        backend: B,
        current_password: Option<&str>,
        new_password: &str,
        params: Argon2Params,
    ) -> Result<VaultPosture, String> {
        let vault = KeyVault::new(backend);
        let status = vault.inspect_status(&self.data_dir)?;
        if status.user_configured {
            let cur = current_password
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Current master password is required to change password".to_owned())?;
            let _ = vault.rotate_master_password(&self.data_dir, cur, new_password, params)?;
        } else {
            let _ = vault.wrap_and_enable_master_password(
                &self.data_dir,
                &self.master_key,
                new_password,
                params,
            )?;
        }
        let next_status = vault.inspect_status(&self.data_dir)?;
        self.posture = posture_from_status(&next_status);
        Ok(self.posture.clone())
    }

    /// Switches back from user master password to OS Keyring auto-unlock after verifying
    /// `current_password` and reading back the stored OS keyring secret.
    pub fn disable_master_password_to_os_keyring(
        &mut self,
        current_password: &str,
    ) -> Result<VaultPosture, String> {
        self.disable_master_password_to_os_keyring_with_backend(PlatformKeyring, current_password)
    }

    pub fn disable_master_password_to_os_keyring_with_backend<B: OsKeyringBackend>(
        &mut self,
        backend: B,
        current_password: &str,
    ) -> Result<VaultPosture, String> {
        if current_password.is_empty() {
            return Err("Current master password is required".to_owned());
        }
        let vault = KeyVault::new(backend);
        let _ = vault.switch_to_os_keyring(&self.data_dir, current_password)?;
        let next_status = vault.inspect_status(&self.data_dir)?;
        self.posture = posture_from_status(&next_status);
        Ok(self.posture.clone())
    }

    pub fn enterprise_policy(&self) -> &EnterprisePolicy {
        &self.policy
    }

    #[cfg(test)]
    pub(crate) fn set_enterprise_policy_for_test(&mut self, policy: EnterprisePolicy) {
        self.policy = policy;
    }

    /// Opens an independent short-lived SQLCipher WAL connection for background network I/O,
    /// avoiding holding `self.inner` across blocking TLS/IMAP/SMTP/OAuth2 operations.
    fn open_bg_vault(&self) -> Result<(MailDatabase, EncryptedBlobStore), String> {
        let db = MailDatabase::open_encrypted(&self.db_path, &self.db_key)?;
        let blobs = EncryptedBlobStore::new_tiered(
            &self.blobs_dir,
            SecretKey::from_bytes(*self.blob_key.as_bytes()),
            SecretKey::from_bytes(*self.blob_db_key.as_bytes()),
        )?;
        Ok((db, blobs))
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountRecord>, String> {
        self.with_readonly_db(|db| db.list_accounts())
    }

    pub fn list_folders(&self, account_id: Option<&str>) -> Result<Vec<FolderRecord>, String> {
        self.with_readonly_db(|db| db.list_folders(account_id))
    }

    fn with_readonly_db<R, F>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&MailDatabase) -> Result<R, String>,
    {
        let pooled = self
            .read_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop();
        let conn = match pooled {
            Some(c) => c,
            None => MailDatabase::open_encrypted_readonly(&self.db_path, &self.db_key)?,
        };
        let res = f(&conn);
        let mut pool = self.read_pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() < 3 {
            pool.push(conn);
        }
        res
    }

    pub fn count_messages_filtered(&self, spec: &MessageListQuerySpec) -> Result<usize, String> {
        self.with_readonly_db(|db| db.count_messages_filtered(spec))
    }

    pub fn fetch_message_page(
        &self,
        spec: &MessageListQuerySpec,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<MessageListItem>, String> {
        self.with_readonly_db(|db| db.fetch_message_page(spec, offset, limit))
    }

    pub fn list_message_ids_in_range(
        &self,
        spec: &MessageListQuerySpec,
        start: usize,
        end_inclusive: usize,
    ) -> Result<Vec<String>, String> {
        self.with_readonly_db(|db| db.list_message_ids_in_range(spec, start, end_inclusive))
    }

    pub fn get_message_by_id(&self, message_id: &str) -> Result<Option<MessageRecord>, String> {
        self.with_readonly_db(|db| db.get_message_by_id(message_id))
    }

    pub fn list_folder_sync_states(
        &self,
        account_id: Option<&str>,
    ) -> Result<Vec<FolderSyncStateRecord>, String> {
        self.with_readonly_db(|db| db.list_folder_sync_states(account_id))
    }

    pub fn bulk_sync_live_snapshot(&self) -> BulkSyncLiveSnapshot {
        let mut snap = self
            .bulk_sync_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        snap.active_accounts = self.bulk_sync_active_count.load(Ordering::Relaxed);
        snap.progress_rev = self.bulk_sync_rev.load(Ordering::Relaxed);
        snap
    }

    pub fn pause_bulk_sync(&self) {
        self.bulk_sync_pause.store(true, Ordering::Relaxed);
        let mut snap = self
            .bulk_sync_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if snap.status == BulkSyncRunStatus::Running
            || snap.status == BulkSyncRunStatus::ThrottledBackoff
        {
            snap.status = BulkSyncRunStatus::Paused;
        }
        for entry in snap.per_account.values_mut() {
            if entry.status == BulkSyncRunStatus::Running
                || entry.status == BulkSyncRunStatus::ThrottledBackoff
            {
                entry.status = BulkSyncRunStatus::Paused;
            }
        }
        self.bulk_sync_rev.fetch_add(1, Ordering::Relaxed);
    }

    /// Launches resumable full-mailbox background sync on dedicated OS threads (`tmail-bulk-*`,
    /// capped at 2 concurrent accounts) so GPUI's `background_executor` and UI never starve.
    pub fn start_or_resume_bulk_sync(
        &self,
        account_id: Option<&str>,
        target_folder_id: Option<String>,
        body_policy: FullSyncBodyPolicy,
        include_spam_trash: bool,
        throttle_ms: u16,
    ) -> Result<usize, String> {
        let configured = self.list_configured_endpoint_account_ids();
        let targets: Vec<String> = match account_id {
            Some(aid) if configured.iter().any(|c| c == aid) => vec![aid.to_owned()],
            Some(_) => return Err("Selected account has no configured IMAP endpoint.".to_owned()),
            None => configured,
        };
        if targets.is_empty() {
            return Ok(0);
        }
        if self.bulk_sync_active_count.load(Ordering::Relaxed) > 0 {
            return Ok(0);
        }
        self.bulk_sync_cancel.store(false, Ordering::Relaxed);
        self.bulk_sync_pause.store(false, Ordering::Relaxed);
        {
            let mut snap = self
                .bulk_sync_snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            snap.status = BulkSyncRunStatus::Running;
            snap.message = None;
        }
        self.bulk_sync_rev.fetch_add(1, Ordering::Relaxed);

        let spawned = targets.len();
        let vault_bg = self.clone();
        let semaphore = Arc::new((Mutex::new(0usize), std::sync::Condvar::new()));
        std::thread::Builder::new()
            .name("tmail-bulk-coord".to_owned())
            .spawn(move || {
                let mut handles = Vec::with_capacity(targets.len());
                for acct_id in targets {
                    let (lock, cvar) = &*semaphore;
                    let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
                    while *active >= 2 {
                        active = cvar.wait(active).unwrap_or_else(|e| e.into_inner());
                    }
                    if vault_bg.bulk_sync_cancel.load(Ordering::Relaxed)
                        || vault_bg.bulk_sync_pause.load(Ordering::Relaxed)
                    {
                        break;
                    }
                    *active += 1;
                    drop(active);

                    let sem_t = Arc::clone(&semaphore);
                    let v_t = vault_bg.clone();
                    let tf = target_folder_id.clone();
                    let t_name = format!("tmail-bulk-{}", &acct_id[..acct_id.len().min(10)]);
                    let h = std::thread::Builder::new().name(t_name).spawn(move || {
                        v_t.bulk_sync_active_count.fetch_add(1, Ordering::Relaxed);
                        if let Ok((db, blobs)) = v_t.open_bg_vault() {
                            if let Ok(connector) = StrictTlsConnector::new() {
                                let ctrl = BulkSyncControl {
                                    cancel: Arc::clone(&v_t.bulk_sync_cancel),
                                    pause: Arc::clone(&v_t.bulk_sync_pause),
                                    foreground_yield: Arc::clone(&v_t.foreground_yield),
                                    throttle_ms: Arc::new(AtomicU64::new(u64::from(
                                        throttle_ms.clamp(20, 2000),
                                    ))),
                                    body_policy,
                                    include_spam_trash,
                                    target_folder_id: tf,
                                };
                                let rep = run_account_bulk_sync(
                                    &db,
                                    &blobs,
                                    &connector,
                                    &v_t.oauth_key,
                                    &acct_id,
                                    &ctrl,
                                    Duration::from_secs(25),
                                    now_epoch_ms(),
                                    |ev| {
                                        let mut snap = v_t
                                            .bulk_sync_snapshot
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        snap.per_account.insert(
                                            ev.account_id.clone(),
                                            AccountBulkSyncProgress {
                                                account_id: ev.account_id,
                                                status: ev.status,
                                                active_folder_id: ev.folder_id.clone(),
                                                active_folder_label: ev.folder_label.clone(),
                                                remote_exists: ev.remote_exists,
                                                synced_headers: ev.synced_headers,
                                                synced_bodies: ev.synced_bodies,
                                                headers_complete: ev.headers_complete,
                                                rate_msgs_per_sec: ev.rate_msgs_per_sec,
                                                message: ev.message.clone(),
                                            },
                                        );
                                        snap.status = ev.status;
                                        snap.active_folder_id = ev.folder_id;
                                        snap.active_folder_label = ev.folder_label;
                                        snap.remote_exists = ev.remote_exists;
                                        snap.synced_headers = ev.synced_headers;
                                        snap.synced_bodies = ev.synced_bodies;
                                        snap.headers_complete = ev.headers_complete;
                                        snap.rate_msgs_per_sec = ev.rate_msgs_per_sec;
                                        snap.message = ev.message;
                                        v_t.bulk_sync_rev.fetch_add(1, Ordering::Relaxed);
                                    },
                                );
                                let mut snap = v_t
                                    .bulk_sync_snapshot
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                let entry = snap
                                    .per_account
                                    .entry(acct_id.clone())
                                    .or_insert_with(|| AccountBulkSyncProgress {
                                        account_id: acct_id.clone(),
                                        ..Default::default()
                                    });
                                entry.status = rep.status;
                                entry.rate_msgs_per_sec = 0;
                                if rep.last_error.is_some() {
                                    entry.message = rep.last_error.clone();
                                }
                                // Keep top-level snapshot reflecting any other account still running
                                // so finishing one small account never masks a large account in progress.
                                if let Some(other) = snap
                                    .per_account
                                    .values()
                                    .find(|p| {
                                        matches!(
                                            p.status,
                                            BulkSyncRunStatus::Running
                                                | BulkSyncRunStatus::ThrottledBackoff
                                        )
                                    })
                                    .cloned()
                                {
                                    snap.status = other.status;
                                    snap.active_folder_id = other.active_folder_id;
                                    snap.active_folder_label = other.active_folder_label;
                                    snap.remote_exists = other.remote_exists;
                                    snap.synced_headers = other.synced_headers;
                                    snap.synced_bodies = other.synced_bodies;
                                    snap.headers_complete = other.headers_complete;
                                    snap.rate_msgs_per_sec = other.rate_msgs_per_sec;
                                    snap.message = other.message;
                                } else {
                                    snap.status = rep.status;
                                    if rep.last_error.is_some() {
                                        snap.message = rep.last_error;
                                    }
                                }
                                v_t.bulk_sync_rev.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        v_t.bulk_sync_active_count.fetch_sub(1, Ordering::Relaxed);
                        let (lock, cvar) = &*sem_t;
                        let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
                        *active = active.saturating_sub(1);
                        cvar.notify_one();
                    });
                    if let Ok(handle) = h {
                        handles.push(handle);
                    }
                }
                for h in handles {
                    let _ = h.join();
                }
            })
            .map_err(|e| format!("spawn bulk sync thread failed: {e}"))?;
        Ok(spawned)
    }

    pub fn search_messages(
        &self,
        account_id: Option<&str>,
        folder_id: Option<&str>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<MessageRecord>, String> {
        self.with_readonly_db(|db| db.search_messages(account_id, folder_id, query, limit))
    }

    pub fn list_attachments(&self, message_id: &str) -> Result<Vec<AttachmentRecord>, String> {
        self.with_readonly_db(|db| db.list_attachments(message_id))
    }

    pub fn load_raw_eml(
        &self,
        account_id: &str,
        raw_blob_uuid: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let Some(uuid) = raw_blob_uuid else {
            return Err("message has no encrypted raw blob UUID".to_owned());
        };
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blobs
            .get_blob(account_id, BlobKind::RawMessage, uuid, None)
    }

    pub fn recent_ledger_entries(&self, limit: usize) -> Result<Vec<OutboundLedgerEntry>, String> {
        self.with_readonly_db(|db| db.recent_ledger_entries(limit))
    }

    pub fn count_ledger_entries(&self) -> Result<u64, String> {
        self.with_readonly_db(|db| db.count_ledger_entries())
    }

    /// Runs one bounded idle-time reparse check (`<= 16` items) without blocking startup.
    pub fn idle_reparse_step(&self, target_version: u32) -> Result<usize, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let batch = guard.db.next_reparse_batch(target_version, 16)?;
        let count = batch.len();
        for (msg_id, _blob) in batch {
            guard.db.mark_reparsed(&msg_id, target_version, 0)?;
        }
        Ok(count)
    }

    pub fn shrink_db_memory(&self) -> Result<(), String> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).db.shrink_memory()
    }

    pub fn list_outbound_queue(
        &self,
        account_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<OutboundQueueRecord>, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .list_outbound_queue(account_id, limit)
    }

    pub fn queue_local_flag_mutation(
        &self,
        account_id: &str,
        message_id: &str,
        kind: PendingActionKind,
        starred: bool,
    ) -> Result<(), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match kind {
            PendingActionKind::MarkRead => {
                guard.db.apply_local_flag_mutation(message_id, Some(false), None, None)?;
            }
            PendingActionKind::MarkUnread => {
                guard.db.apply_local_flag_mutation(message_id, Some(true), None, None)?;
            }
            PendingActionKind::SetStarred => {
                guard.db.apply_local_flag_mutation(message_id, None, Some(starred), None)?;
            }
            _ => {}
        }
        let now_ms = now_epoch_ms();
        guard.db.enqueue_pending_action(&PendingAction {
            id: format!("pa-{now_ms}-{message_id}"),
            account_id: account_id.to_owned(),
            message_id: message_id.to_owned(),
            kind,
            payload_json: format!("{{\"starred\":{starred}}}"),
            idempotency_key: format!("ui-{account_id}-{message_id}-{kind:?}-{now_ms}"),
            attempts: 0,
            created_at_ms: now_ms,
        })?;
        Ok(())
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn queue_anonymous_reply(
        &self,
        account_id: &str,
        from_email: &str,
        to_email: &str,
        subject: &str,
        body: &str,
        undo_delay_secs: u64,
    ) -> Result<OutboundQueueRecord, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_ms = now_epoch_ms();
        let to = vec![to_email.to_owned()];
        let req = OutboundBuildRequest {
            from_email,
            to_emails: &to,
            cc_emails: &[],
            bcc_emails: &[],
            subject,
            body_plain: body,
            body_html: None,
            in_reply_to: None,
            references: None,
            now_epoch_secs: now_ms / 1000,
            policy: AnonymousOutboundPolicy::default(),
            attachments: &[],
        };
        let idem = format!("reply-{account_id}-{now_ms}");
        queue_outbound_message(
            &guard.db,
            &guard.blobs,
            &req,
            account_id,
            &idem,
            undo_delay_secs,
            now_ms,
        )
    }

    pub fn cancel_outbound_if_delayed(&self, outbound_id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .cancel_outbound_if_delayed(outbound_id)
    }

    pub fn process_due_outbound_detailed(&self) -> Result<SendProcessReport, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, blobs) = self.open_bg_vault()?;
        process_due_outbound(
            &db,
            &blobs,
            &connector,
            &self.oauth_key,
            now_epoch_ms(),
            Duration::from_secs(15),
        )
    }

    pub fn retry_pending_outbound_now(&self) -> Result<SendProcessReport, String> {
        let now_ms = now_epoch_ms();
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let queued = guard.db.list_outbound_queue(None, 50)?;
            for item in queued {
                if item.status == mail_core::domain::OutboundSendStatus::Failed {
                    let _ = guard.db.transition_outbound_status(
                        &item.id,
                        mail_core::domain::OutboundSendStatus::Ready,
                        item.attempts,
                        None,
                    );
                }
            }
        }
        let connector = StrictTlsConnector::new()?;
        let (db, blobs) = self.open_bg_vault()?;
        process_due_outbound(
            &db,
            &blobs,
            &connector,
            &self.oauth_key,
            now_ms,
            Duration::from_secs(15),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_or_update_configured_account(
        &self,
        existing_account_id: Option<&str>,
        provider_id: &str,
        email: &str,
        imap_host: &str,
        imap_port: u16,
        smtp_host: &str,
        smtp_port: u16,
        auth_mode: AuthMode,
        oauth_client_id: Option<String>,
        app_password: &str,
        testing_mode: bool,
        sent_policy_override: Option<String>,
    ) -> Result<String, String> {
        self.save_or_update_configured_account_with_label(
            existing_account_id,
            None,
            provider_id,
            email,
            imap_host,
            imap_port,
            smtp_host,
            smtp_port,
            auth_mode,
            oauth_client_id,
            app_password,
            testing_mode,
            sent_policy_override,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_or_update_configured_account_with_label(
        &self,
        existing_account_id: Option<&str>,
        display_label: Option<&str>,
        provider_id: &str,
        email: &str,
        imap_host: &str,
        imap_port: u16,
        smtp_host: &str,
        smtp_port: u16,
        auth_mode: AuthMode,
        oauth_client_id: Option<String>,
        app_password: &str,
        testing_mode: bool,
        sent_policy_override: Option<String>,
    ) -> Result<String, String> {
        let clean_email = email.trim();
        if clean_email.is_empty() || !clean_email.contains('@') {
            return Err("Valid email address is required".to_owned());
        }
        let clean_imap_host = imap_host.trim();
        let clean_smtp_host = smtp_host.trim();
        if clean_imap_host.is_empty() || clean_smtp_host.is_empty() {
            return Err("IMAP and SMTP hostnames are required".to_owned());
        }
        if imap_port == 0 || smtp_port == 0 {
            return Err("IMAP and SMTP ports must be between 1 and 65535".to_owned());
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_ms = now_epoch_ms();
        let acct_id = existing_account_id
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                format!(
                    "acct-{}",
                    clean_email
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .take(18)
                        .collect::<String>()
                        .to_ascii_lowercase()
                )
            });
        let existing_accounts = guard.db.list_accounts()?;
        let existing_acct = existing_accounts.iter().find(|a| a.id == acct_id);
        let next_idx = existing_acct
            .map(|a| a.color_index)
            .unwrap_or(existing_accounts.len() as u16);
        let resolved_label = display_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| existing_acct.map(|a| a.label.clone()))
            .unwrap_or_else(|| format!("{provider_id} ({clean_email})"));
        guard.db.upsert_account(&AccountRecord {
            id: acct_id.clone(),
            label: resolved_label,
            email: clean_email.to_owned(),
            provider_id: provider_id.to_owned(),
            color_index: next_idx,
            sent_policy_override,
            sync_state: AccountSyncState::Synced,
            created_at_ms: existing_acct.map(|a| a.created_at_ms).unwrap_or(now_ms),
        })?;
        guard.db.upsert_account_endpoint(&AccountEndpointRecord {
            account_id: acct_id.clone(),
            imap_host: clean_imap_host.to_owned(),
            imap_port,
            imap_tls: TlsMode::ImplicitTls,
            smtp_host: clean_smtp_host.to_owned(),
            smtp_port,
            smtp_tls: if smtp_port == 587 {
                TlsMode::StartTls
            } else {
                TlsMode::ImplicitTls
            },
            auth_mode,
            oauth_client_id: oauth_client_id.filter(|s| !s.trim().is_empty()),
            oauth_testing_mode: testing_mode,
            sent_folder_override: None,
        })?;
        match auth_mode {
            AuthMode::AppPassword => {
                // Google displays 16-char Gmail App Passwords in 4-char space-separated groups;
                // strip ASCII whitespace automatically so pasting works out of the box.
                let normalized_pw = if provider_id.eq_ignore_ascii_case("gmail") {
                    app_password
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect::<String>()
                } else {
                    app_password.to_owned()
                };
                let secret = StoredAccountSecret::AppPassword {
                    username: clean_email.to_owned(),
                    password: normalized_pw,
                };
                guard
                    .db
                    .store_account_secret(&self.oauth_key, &acct_id, &secret, now_ms)?;
            }
            AuthMode::OAuth2Pkce => {
                let existing_secret = guard
                    .db
                    .load_account_secret(&self.oauth_key, &acct_id)
                    .ok()
                    .flatten();
                if !matches!(existing_secret, Some(StoredAccountSecret::OAuth2 { .. })) {
                    let secret = StoredAccountSecret::OAuth2 {
                        username: clean_email.to_owned(),
                        access_token: String::new(),
                        refresh_token: String::new(),
                        expires_at_ms: 0,
                        issued_at_ms: now_ms,
                        testing_mode,
                    };
                    guard
                        .db
                        .store_account_secret(&self.oauth_key, &acct_id, &secret, now_ms)?;
                }
            }
        }
        // Clear any stale error/backoff cursor from previous auth failures so sync runs immediately.
        let _ = guard.db.upsert_sync_cursor(&SyncCursorRecord {
            account_id: acct_id.clone(),
            protocol: mail_core::domain::AccountProtocol::ImapSmtp,
            mailbox_state: None,
            email_state: None,
            last_sync_ms: now_ms,
            consecutive_failures: 0,
            backoff_until_ms: 0,
            last_error: None,
        });
        let inbox_id = format!("{acct_id}:inbox");
        if guard.db.get_folder(&inbox_id)?.is_none() {
            guard.db.upsert_folder(&FolderRecord {
                id: inbox_id,
                account_id: acct_id.clone(),
                remote_name: "INBOX".to_owned(),
                label: "Inbox".to_owned(),
                kind: FolderKind::Inbox,
                uid_validity: 0,
                uid_next: 1,
                highest_modseq: 0,
                unread_count: 0,
                total_count: 0,
            })?;
        }
        Ok(acct_id)
    }

    pub fn save_jmap_account_endpoint(
        &self,
        existing_account_id: Option<&str>,
        email: &str,
        session_url: &str,
        secret_or_token: &str,
    ) -> Result<String, String> {
        self.save_jmap_account_endpoint_with_label(
            existing_account_id,
            None,
            email,
            session_url,
            secret_or_token,
        )
    }

    pub fn save_jmap_account_endpoint_with_label(
        &self,
        existing_account_id: Option<&str>,
        display_label: Option<&str>,
        email: &str,
        session_url: &str,
        secret_or_token: &str,
    ) -> Result<String, String> {
        let clean_email = email.trim();
        if clean_email.is_empty() || !clean_email.contains('@') {
            return Err("Valid email address is required".to_owned());
        }
        let clean_session = session_url.trim();
        if !clean_session.starts_with("https://") {
            return Err("JMAP Session URL must use https:// (Strict TLS)".to_owned());
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_ms = now_epoch_ms();
        let acct_id = existing_account_id
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                format!(
                    "acct-{}",
                    clean_email
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .take(18)
                        .collect::<String>()
                        .to_ascii_lowercase()
                )
            });
        let existing_accounts = guard.db.list_accounts()?;
        let existing_acct = existing_accounts.iter().find(|a| a.id == acct_id);
        let next_idx = existing_acct
            .map(|a| a.color_index)
            .unwrap_or(existing_accounts.len() as u16);
        let resolved_label = display_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| existing_acct.map(|a| a.label.clone()))
            .unwrap_or_else(|| format!("JMAP ({clean_email})"));
        guard.db.upsert_account(&AccountRecord {
            id: acct_id.clone(),
            label: resolved_label,
            email: clean_email.to_owned(),
            provider_id: "jmap".to_owned(),
            color_index: next_idx,
            sent_policy_override: None,
            sync_state: existing_acct
                .map(|a| a.sync_state)
                .unwrap_or(AccountSyncState::Synced),
            created_at_ms: existing_acct.map(|a| a.created_at_ms).unwrap_or(now_ms),
        })?;
        guard.db.upsert_jmap_endpoint(&JmapEndpointRecord {
            account_id: acct_id.clone(),
            session_url: clean_session.to_owned(),
            api_url: String::new(),
            download_url: String::new(),
            upload_url: String::new(),
            primary_account_id: String::new(),
            username: clean_email.to_owned(),
            updated_at_ms: now_ms,
        })?;
        if !secret_or_token.is_empty()
            || guard
                .db
                .load_account_secret(&self.oauth_key, &acct_id)
                .ok()
                .flatten()
                .is_none()
        {
            let secret = StoredAccountSecret::AppPassword {
                username: clean_email.to_owned(),
                password: secret_or_token.to_owned(),
            };
            guard
                .db
                .store_account_secret(&self.oauth_key, &acct_id, &secret, now_ms)?;
        }
        let inbox_id = format!("{acct_id}:inbox");
        if guard.db.get_folder(&inbox_id)?.is_none() {
            guard.db.upsert_folder(&FolderRecord {
                id: inbox_id,
                account_id: acct_id.clone(),
                remote_name: "INBOX".to_owned(),
                label: "Inbox".to_owned(),
                kind: FolderKind::Inbox,
                uid_validity: 0,
                uid_next: 1,
                highest_modseq: 0,
                unread_count: 0,
                total_count: 0,
            })?;
        }
        Ok(acct_id)
    }

    pub fn get_account_endpoint(
        &self,
        account_id: &str,
    ) -> Result<Option<AccountEndpointRecord>, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .get_account_endpoint(account_id)
    }

    pub fn list_configured_endpoint_account_ids(&self) -> Vec<String> {
        self.with_readonly_db(|db| {
            let mut ids = db
                .list_configured_endpoint_account_ids()
                .unwrap_or_default();
            if let Ok(jmap_eps) = db.list_jmap_endpoints() {
                for ep in jmap_eps {
                    if !ids.contains(&ep.account_id) {
                        ids.push(ep.account_id);
                    }
                }
            }
            Ok(ids)
        })
        .unwrap_or_default()
    }

    pub fn start_oauth2_pkce_session(
        &self,
        provider_id: &str,
        client_id: &str,
        testing_mode: bool,
    ) -> Result<LoopbackPkceSession, String> {
        let cfg = match provider_id.to_ascii_lowercase().as_str() {
            "outlook" => OAuthProviderConfig::outlook(client_id),
            _ => OAuthProviderConfig::gmail(client_id, testing_mode),
        };
        LoopbackPkceSession::start(cfg)
    }

    pub fn complete_oauth2_pkce_login(
        &self,
        session: &LoopbackPkceSession,
        account_id: &str,
        email: &str,
        testing_mode: bool,
        cancel: &AtomicBool,
        timeout: Duration,
    ) -> Result<String, String> {
        let code = session.wait_for_code_cancellable(timeout, cancel)?;
        let connector = StrictTlsConnector::new()?;
        let now_ms = now_epoch_ms();
        let (db, _) = self.open_bg_vault()?;
        let receipt = match session.exchange_code_detailed(
            &connector,
            code.as_str(),
            Duration::from_secs(15),
        ) {
            Ok(r) => r,
            Err(err) => {
                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_ms,
                    category: EgressCategory::OAuth2,
                    target_host: err.target_host,
                    reason: format!(
                        "OAuth2 PKCE authorization code exchange failed for {account_id}: {}",
                        err.message
                    ),
                    bytes_sent: err.bytes_sent,
                    allowed: false,
                });
                return Err(err.message);
            }
        };

        let _ = db.record_ledger_entry(&OutboundLedgerEntry {
            id: 0,
            timestamp_ms: now_ms,
            category: EgressCategory::OAuth2,
            target_host: receipt.target_host,
            reason: format!("OAuth2 PKCE authorization code exchange for {account_id}"),
            bytes_sent: receipt.bytes_sent,
            allowed: true,
        });

        let existing_refresh = match db.load_account_secret(&self.oauth_key, account_id) {
            Ok(Some(StoredAccountSecret::OAuth2 {
                ref refresh_token, ..
            })) if !refresh_token.trim().is_empty() => refresh_token.clone(),
            _ => String::new(),
        };
        let refresh_token = receipt
            .bundle
            .refresh_token
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(existing_refresh);
        let expires_at_ms = now_ms + receipt.bundle.expires_in_secs.saturating_mul(1000);

        db.store_account_secret(
            &self.oauth_key,
            account_id,
            &StoredAccountSecret::OAuth2 {
                username: email.trim().to_owned(),
                access_token: receipt.bundle.access_token.clone(),
                refresh_token,
                expires_at_ms,
                issued_at_ms: now_ms,
                testing_mode,
            },
            now_ms,
        )?;
        db.update_account_sync_state(account_id, AccountSyncState::Synced)?;
        Ok(format!(
            "OAuth2 authorized for {} (expires in {}s)",
            email.trim(),
            receipt.bundle.expires_in_secs
        ))
    }

    pub fn sync_account_now(&self, account_id: &str) -> Result<String, String> {
        let Some(_sync_guard) =
            SyncAccountGuard::try_acquire(&self.in_flight_sync_accounts, account_id)
        else {
            return Ok("Sync already in progress (skipped duplicate replay)".to_owned());
        };
        let connector = StrictTlsConnector::new()?;
        let (db, blobs) = self.open_bg_vault()?;
        let now_ms = now_epoch_ms();
        if let Some(jmap_ep) = db.get_jmap_endpoint(account_id)? {
            let cursor = db.get_sync_cursor(account_id).ok().flatten();
            let rep = sync_jmap_endpoint_incremental(
                &db,
                &blobs,
                &connector,
                &self.oauth_key,
                &jmap_ep,
                cursor.as_ref(),
                200,
                Duration::from_secs(15),
                now_ms,
            )?;
            let _ = db.upsert_sync_cursor(&SyncCursorRecord {
                account_id: account_id.to_owned(),
                protocol: mail_core::domain::AccountProtocol::Jmap,
                mailbox_state: rep.next_mailbox_state,
                email_state: rep.next_email_state,
                last_sync_ms: now_ms,
                consecutive_failures: 0,
                backoff_until_ms: 0,
                last_error: None,
            });
            return Ok(format!(
                "JMAP synced {} folder(s) / {} msg(s)",
                rep.folders_synced, rep.messages_upserted
            ));
        }
        let rep = match sync_account_window(
            &db,
            &connector,
            &self.oauth_key,
            account_id,
            200,
            Duration::from_secs(25),
            now_ms,
        ) {
            Ok(rep) => {
                let _ = db.upsert_sync_cursor(&SyncCursorRecord {
                    account_id: account_id.to_owned(),
                    protocol: mail_core::domain::AccountProtocol::ImapSmtp,
                    mailbox_state: None,
                    email_state: None,
                    last_sync_ms: now_ms,
                    consecutive_failures: 0,
                    backoff_until_ms: 0,
                    last_error: None,
                });
                rep
            }
            Err(err) => {
                let prev_fails = db
                    .get_sync_cursor(account_id)
                    .ok()
                    .flatten()
                    .map_or(0, |c| c.consecutive_failures);
                let _ = db.upsert_sync_cursor(&SyncCursorRecord {
                    account_id: account_id.to_owned(),
                    protocol: mail_core::domain::AccountProtocol::ImapSmtp,
                    mailbox_state: None,
                    email_state: None,
                    last_sync_ms: now_ms,
                    consecutive_failures: prev_fails.saturating_add(1),
                    backoff_until_ms: 0,
                    last_error: Some(err.clone()),
                });
                return Err(err);
            }
        };
        let inbox_id = db
            .list_folders(Some(account_id))
            .unwrap_or_default()
            .into_iter()
            .find(|f| f.kind == FolderKind::Inbox)
            .map(|f| f.id);
        let filtered = inbox_id
            .as_deref()
            .map(|fid| apply_filter_rules_with_db(&db, Some(account_id), fid).unwrap_or(0))
            .unwrap_or(0);
        Ok(format!(
            "Synced {} folders / {} metadata ({} pending replayed, {} filtered, {} older remaining)",
            rep.folders_synced,
            rep.metadata_upserted,
            rep.pending_replayed,
            filtered,
            rep.backfill_remaining
        ))
    }

    /// On-demand windowed IMAP metadata sync for a single folder (Archive/Drafts/Trash/Spam/custom).
    pub fn sync_folder_window_now(
        &self,
        account_id: &str,
        folder_id: &str,
        window_size: usize,
    ) -> Result<String, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, _) = self.open_bg_vault()?;
        let now_ms = now_epoch_ms();
        let rep = sync_single_folder_window(
            &db,
            &connector,
            &self.oauth_key,
            account_id,
            folder_id,
            window_size,
            Duration::from_secs(15),
            now_ms,
        )?;
        let filtered = apply_filter_rules_with_db(&db, Some(account_id), folder_id).unwrap_or(0);
        Ok(format!(
            "Folder sync complete: {} metadata ({} filtered, {} older remaining)",
            rep.metadata_upserted, filtered, rep.backfill_remaining
        ))
    }

    pub fn sync_all_accounts_incremental(&self) -> Result<MultiAccountSyncSummary, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, blobs) = self.open_bg_vault()?;
        Ok(
            mail_protocol::multi_sync::sync_all_configured_accounts_incremental_guarded(
                &db,
                &blobs,
                &connector,
                &self.oauth_key,
                now_epoch_ms(),
                Duration::from_secs(15),
                |acct_id| SyncAccountGuard::try_acquire(&self.in_flight_sync_accounts, acct_id),
            ),
        )
    }

    pub fn list_sync_cursors(&self) -> Result<Vec<SyncCursorRecord>, String> {
        self.with_readonly_db(|db| db.list_sync_cursors())
    }

    pub fn list_sync_failures(
        &self,
        account_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SyncFailureRecord>, String> {
        self.with_readonly_db(|db| db.list_sync_failures(account_id, limit))
    }

    pub fn update_account_profile(
        &self,
        account_id: &str,
        label: &str,
        color_index: u16,
    ) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .update_account_profile(account_id, label, color_index)
    }

    /// Transactionally deletes an account, FTS5 entries, dependent rows,
    /// its per-account small-blob DB (`O(1)`), and any remaining large/legacy disk blobs.
    pub fn delete_account_permanently(&self, account_id: &str) -> Result<usize, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let purged = guard.db.delete_account_cascade(account_id)?;
        let _ = guard.blobs.delete_account_store(account_id);
        let _ = guard.remote_cache.delete_for_account(account_id);
        for uuid in &purged.raw_mail_uuids {
            let _ = guard.blobs.delete_blob(None, BlobKind::RawMessage, uuid);
        }
        for uuid in &purged.attachment_uuids {
            let _ = guard.blobs.delete_blob(None, BlobKind::Attachment, uuid);
        }
        for uuid in &purged.draft_uuids {
            let _ = guard.blobs.delete_blob(None, BlobKind::Draft, uuid);
        }
        Ok(purged.deleted_messages)
    }

    /// Permanently purges selected messages, FTS5 rows, and encrypted raw/attachment blobs.
    pub fn purge_messages_permanently(
        &self,
        message_ids: &[String],
    ) -> Result<(usize, usize), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let purged = guard.db.purge_messages_permanently(message_ids)?;
        let _ = guard
            .remote_cache
            .delete_for_messages(&purged.purged_message_ids);
        let mut blobs_removed = 0usize;
        for (acct_id, uuid) in &purged.raw_mail_uuids {
            if guard
                .blobs
                .delete_blob(Some(acct_id.as_str()), BlobKind::RawMessage, uuid)
                .is_ok()
            {
                blobs_removed += 1;
            }
        }
        for (acct_id, uuid) in &purged.attachment_uuids {
            if guard
                .blobs
                .delete_blob(Some(acct_id.as_str()), BlobKind::Attachment, uuid)
                .is_ok()
            {
                blobs_removed += 1;
            }
        }
        if blobs_removed >= 20 {
            let _ = guard.blobs.incremental_vacuum_all(128);
        }
        Ok((purged.purged_messages, blobs_removed))
    }

    /// Permanently empties `trash` or `spam` (optionally filtered by account) and unlinks blobs.
    pub fn empty_folder_permanently(
        &self,
        account_id: Option<&str>,
        folder_id: &str,
    ) -> Result<(usize, usize), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let purged = guard.db.purge_folder_messages(account_id, folder_id)?;
        let _ = guard
            .remote_cache
            .delete_for_messages(&purged.purged_message_ids);
        let mut blobs_removed = 0usize;
        for (acct_id, uuid) in &purged.raw_mail_uuids {
            if guard
                .blobs
                .delete_blob(Some(acct_id.as_str()), BlobKind::RawMessage, uuid)
                .is_ok()
            {
                blobs_removed += 1;
            }
        }
        for (acct_id, uuid) in &purged.attachment_uuids {
            if guard
                .blobs
                .delete_blob(Some(acct_id.as_str()), BlobKind::Attachment, uuid)
                .is_ok()
            {
                blobs_removed += 1;
            }
        }
        if blobs_removed >= 20 {
            let _ = guard.blobs.incremental_vacuum_all(128);
        }
        Ok((purged.purged_messages, blobs_removed))
    }

    pub fn create_custom_folder(
        &self,
        account_id: &str,
        label: &str,
    ) -> Result<FolderRecord, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .create_custom_folder(account_id, label)
    }

    pub fn delete_custom_folder(&self, folder_id: &str) -> Result<usize, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_custom_folder(folder_id)
    }

    /// Imports `.eml`, Thunderbird `.mbox` (or extensionless mailbox), Foxmail `.box`,
    /// or a directory tree into the encrypted local SQLCipher vault with zero network egress.
    pub fn import_mail_from_path(
        &self,
        path: &Path,
        target_account_id: Option<&str>,
        target_folder_name: &str,
    ) -> Result<ImportSummary, String> {
        let folder_name = target_folder_name.trim();
        let folder_name = if folder_name.is_empty() {
            "Imported"
        } else {
            folder_name
        };
        let (items, read_errors) = mail_protocol::import::read_import_path(path)?;
        let mut summary = ImportSummary {
            total_scanned: items.len(),
            failed: read_errors.len(),
            target_folder_name: folder_name.to_owned(),
            errors_sample: read_errors.into_iter().take(5).collect(),
            ..ImportSummary::default()
        };

        let (bg_db, bg_blobs) = self.open_bg_vault()?;
        let now_ms = now_epoch_ms();
        let account_id = if let Some(aid) = target_account_id.filter(|s| !s.is_empty()) {
            aid.to_owned()
        } else if let Some(first) = bg_db.list_accounts()?.into_iter().next() {
            first.id
        } else {
            let local_acct = AccountRecord {
                id: "acct-local-archive".to_owned(),
                label: "Local Archive".to_owned(),
                email: "local-archive@tmail.local".to_owned(),
                provider_id: "local".to_owned(),
                color_index: 2,
                sent_policy_override: None,
                sync_state: AccountSyncState::Synced,
                created_at_ms: now_ms,
            };
            bg_db.upsert_account(&local_acct)?;
            local_acct.id
        };
        summary.target_account_id = account_id.clone();

        let existing_folder = bg_db
            .list_folders(Some(&account_id))?
            .into_iter()
            .find(|f| f.label.eq_ignore_ascii_case(folder_name) || f.remote_name.eq_ignore_ascii_case(folder_name));
        let folder = match existing_folder {
            Some(f) => f,
            None => bg_db.create_custom_folder(&account_id, folder_name)?,
        };
        summary.target_folder_id = folder.id.clone();

        let mut staged = Vec::new();
        for (idx, item) in items.into_iter().enumerate() {
            let meta = mail_protocol::import::parse_import_meta(&item.raw_eml);
            let digest = mail_security::scanner::sha256_hex(&item.raw_eml);
            let dedup_id = meta
                .message_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("<sha256-{digest}@tmail.import>"));

            if bg_db
                .has_message_id_in_account(&account_id, &dedup_id)
                .unwrap_or(false)
            {
                summary.skipped_duplicates += 1;
                continue;
            }
            staged.push((idx, item, meta, digest, dedup_id));
        }

        // Write blobs in batches of 200 inside one SQLCipher transaction per batch.
        for chunk in staged.chunks(200) {
            let batch_inputs: Vec<(BlobKind, &[u8])> = chunk
                .iter()
                .map(|(_, item, _, _, _)| (BlobKind::RawMessage, item.raw_eml.as_slice()))
                .collect();
            let receipts = match bg_blobs.put_blobs_batch(&account_id, &batch_inputs) {
                Ok(r) => r,
                Err(e) => {
                    for (_, item, _, _, _) in chunk {
                        summary.failed += 1;
                        if summary.errors_sample.len() < 5 {
                            summary.errors_sample.push(format!("{}: {e}", item.source_label));
                        }
                    }
                    continue;
                }
            };
            for ((idx, item, meta, digest, dedup_id), receipt) in chunk.iter().zip(receipts) {
                let msg_id = format!("imp-{}-{idx}", &digest[..12]);
                let date_label = meta
                    .date_header
                    .as_deref()
                    .map(|d| d.chars().take(16).collect::<String>())
                    .unwrap_or_else(|| "Imported".to_owned());
                let msg = MessageRecord {
                    id: msg_id.clone(),
                    account_id: account_id.clone(),
                    folder_id: folder.id.clone(),
                    uid: None,
                    gm_msgid: None,
                    gm_thrid: None,
                    message_id: Some(dedup_id.clone()),
                    in_reply_to: meta.in_reply_to.clone(),
                    references_header: meta.references_header.clone(),
                    thread_id: msg_id.clone(),
                    subject: meta.subject.clone(),
                    sender_name: meta.sender_name.clone(),
                    sender_address: meta.sender_address.clone(),
                    recipients_json: serde_json::to_string(&meta.recipients)
                        .unwrap_or_else(|_| "[]".to_owned()),
                    date_epoch_ms: now_ms.saturating_sub(*idx as i64),
                    time_label: date_label,
                    date_group: "Imported".to_owned(),
                    preview: meta.preview.clone(),
                    tags_json: "[]".to_owned(),
                    spf_pass: false,
                    dkim_pass: false,
                    dmarc_pass: false,
                    unread: !item.is_read_hint.unwrap_or(true),
                    starred: item.is_starred_hint.unwrap_or(false),
                    has_attachments: meta.has_attachments,
                    phishing_warning: false,
                    scan_state: None,
                    mime_plan_version: 0,
                    mime_plan_json: None,
                    raw_blob_uuid: Some(receipt.uuid),
                    reparse_version: 0,
                };
                if let Err(e) = bg_db.upsert_message(&msg, &meta.preview) {
                    summary.failed += 1;
                    if summary.errors_sample.len() < 5 {
                        summary.errors_sample.push(format!("{}: {e}", item.source_label));
                    }
                    continue;
                }
                summary.imported += 1;
            }
        }
        Ok(summary)
    }

    /// Auto-detects local Thunderbird profile directories on Windows and Linux.
    pub fn discover_thunderbird_profiles(
        &self,
    ) -> Vec<mail_protocol::thunderbird_import::ThunderbirdProfileCandidate> {
        mail_protocol::thunderbird_import::discover_local_thunderbird_profiles()
    }

    /// Migrates full IMAP/SMTP accounts, decrypted passwords (`key4.db` + `logins.json`),
    /// and optionally historical mailbox messages from a Thunderbird Profile folder or Export `.zip`.
    pub fn import_thunderbird_profile(
        &self,
        source_path: &Path,
        primary_password: &str,
        include_messages: bool,
    ) -> Result<ThunderbirdMigrationSummary, String> {
        use mail_protocol::thunderbird_import::{
            decrypt_thunderbird_logins, parse_thunderbird_accounts, read_thunderbird_export_zip,
        };
        use mail_storage::db::read_thunderbird_key4_rows;

        let is_zip = source_path.is_file()
            && source_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("zip"));

        let mut summary = ThunderbirdMigrationSummary::default();
        let (prefs_js, logins_json, key4_raw, zip_mailboxes) = if is_zip {
            let extracted = read_thunderbird_export_zip(source_path, include_messages)?;
            let key4_raw = if let Some(ref k4_bytes) = extracted.key4_db_bytes {
                let tmp = mail_platform::create_owner_only_temp_file("tmail-tb-key4", k4_bytes)?;
                let res = read_thunderbird_key4_rows(&tmp);
                mail_platform::secure_remove_temp_file(&tmp);
                Some(res.map_err(|e| format!("Failed reading Thunderbird key4.db from ZIP: {e}"))?)
            } else {
                None
            };
            (
                extracted.prefs_js,
                extracted.logins_json,
                key4_raw,
                extracted.mailbox_files,
            )
        } else if source_path.is_dir() {
            let prefs_path = source_path.join("prefs.js");
            let prefs_js = std::fs::read_to_string(&prefs_path).map_err(|e| {
                format!(
                    "Selected folder is not a Thunderbird profile (missing prefs.js at `{}`): {e}",
                    prefs_path.display()
                )
            })?;
            let logins_json = std::fs::read_to_string(source_path.join("logins.json")).ok();
            let key4_path = source_path.join("key4.db");
            let key4_raw = if key4_path.is_file() {
                Some(
                    read_thunderbird_key4_rows(&key4_path)
                        .map_err(|e| format!("Failed reading Thunderbird key4.db: {e}"))?,
                )
            } else {
                None
            };
            (prefs_js, logins_json, key4_raw, Vec::new())
        } else {
            return Err(
                "Please select a Thunderbird profile folder (containing prefs.js) or Thunderbird Export .zip."
                    .to_owned(),
            );
        };

        let logins = match (key4_raw.as_ref(), logins_json.as_deref()) {
            (Some(k4), Some(lj)) => decrypt_thunderbird_logins(k4, lj, primary_password)?,
            _ => Vec::new(),
        };
        summary.passwords_decrypted = logins.len();

        let parsed_accounts = parse_thunderbird_accounts(&prefs_js, &logins);
        if parsed_accounts.is_empty() {
            return Err("No IMAP/SMTP accounts found in Thunderbird prefs.js.".to_owned());
        }

        let now_ms = now_epoch_ms();
        let mut mail_dirs_to_import: Vec<(String, PathBuf)> = Vec::new();
        let mut first_imported_acct_id: Option<String> = None;

        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut existing_accounts = guard.db.list_accounts()?;

            for tb in &parsed_accounts {
                if tb.is_pop3_only {
                    summary.accounts_skipped_pop3 += 1;
                    summary.warnings.push(format!(
                        "Skipped POP3-only account `{}` (Tmail uses IMAP/JMAP)",
                        tb.email
                    ));
                    continue;
                }
                let clean_email = tb.email.trim();
                if clean_email.is_empty() || tb.imap_host.trim().is_empty() {
                    continue;
                }
                let existing_acct = existing_accounts
                    .iter()
                    .find(|a| a.email.eq_ignore_ascii_case(clean_email))
                    .cloned();
                let acct_id = existing_acct
                    .as_ref()
                    .map(|a| a.id.clone())
                    .unwrap_or_else(|| next_unique_id("acct-tb"));
                let color_index = existing_acct
                    .as_ref()
                    .map(|a| a.color_index)
                    .unwrap_or(existing_accounts.len() as u16);

                let acct_rec = AccountRecord {
                    id: acct_id.clone(),
                    label: tb.label.clone(),
                    email: clean_email.to_owned(),
                    provider_id: tb.provider_id.clone(),
                    color_index,
                    sent_policy_override: None,
                    sync_state: AccountSyncState::Synced,
                    created_at_ms: existing_acct
                        .as_ref()
                        .map(|a| a.created_at_ms)
                        .unwrap_or(now_ms),
                };
                guard.db.upsert_account(&acct_rec)?;
                if existing_acct.is_none() {
                    existing_accounts.push(acct_rec);
                }

                guard.db.upsert_account_endpoint(&AccountEndpointRecord {
                    account_id: acct_id.clone(),
                    imap_host: tb.imap_host.clone(),
                    imap_port: tb.imap_port,
                    imap_tls: tb.imap_tls,
                    smtp_host: tb.smtp_host.clone(),
                    smtp_port: tb.smtp_port,
                    smtp_tls: tb.smtp_tls,
                    auth_mode: tb.auth_mode,
                    oauth_client_id: None,
                    oauth_testing_mode: false,
                    sent_folder_override: None,
                })?;

                match tb.auth_mode {
                    AuthMode::AppPassword => {
                        if let Some(pw) = tb.password.as_deref().filter(|s| !s.is_empty()) {
                            let secret = StoredAccountSecret::AppPassword {
                                username: tb.username.clone(),
                                password: pw.to_owned(),
                            };
                            guard.db.store_account_secret(
                                &self.oauth_key,
                                &acct_id,
                                &secret,
                                now_ms,
                            )?;
                            summary.accounts_ready_password += 1;
                        } else {
                            let secret = StoredAccountSecret::AppPassword {
                                username: tb.username.clone(),
                                password: String::new(),
                            };
                            guard.db.store_account_secret(
                                &self.oauth_key,
                                &acct_id,
                                &secret,
                                now_ms,
                            )?;
                            summary.accounts_missing_password += 1;
                            summary.warnings.push(format!(
                                "No saved password found in logins.json for `{}`",
                                clean_email
                            ));
                        }
                    }
                    AuthMode::OAuth2Pkce => {
                        let existing_secret = guard
                            .db
                            .load_account_secret(&self.oauth_key, &acct_id)
                            .ok()
                            .flatten();
                        if !matches!(existing_secret, Some(StoredAccountSecret::OAuth2 { .. })) {
                            let secret = StoredAccountSecret::OAuth2 {
                                username: tb.username.clone(),
                                access_token: String::new(),
                                refresh_token: String::new(),
                                expires_at_ms: 0,
                                issued_at_ms: now_ms,
                                testing_mode: false,
                            };
                            guard.db.store_account_secret(
                                &self.oauth_key,
                                &acct_id,
                                &secret,
                                now_ms,
                            )?;
                        }
                        summary.accounts_need_oauth += 1;
                    }
                }

                let inbox_id = format!("{acct_id}:inbox");
                if guard.db.get_folder(&inbox_id)?.is_none() {
                    guard.db.upsert_folder(&FolderRecord {
                        id: inbox_id,
                        account_id: acct_id.clone(),
                        remote_name: "INBOX".to_owned(),
                        label: "Inbox".to_owned(),
                        kind: FolderKind::Inbox,
                        uid_validity: 0,
                        uid_next: 1,
                        highest_modseq: 0,
                        unread_count: 0,
                        total_count: 0,
                    })?;
                }

                if first_imported_acct_id.is_none() {
                    first_imported_acct_id = Some(acct_id.clone());
                }
                if include_messages && !is_zip {
                    if let Some(ref rel) = tb.mail_dir_rel {
                        if let Some(safe_rel) =
                            mail_protocol::thunderbird_import::sanitize_profile_relative_path(rel)
                        {
                            if let Ok(base_canon) = std::fs::canonicalize(source_path) {
                                let candidate = source_path.join(&safe_rel);
                                if let Ok(cand_canon) = std::fs::canonicalize(&candidate) {
                                    if cand_canon.starts_with(&base_canon) && cand_canon.is_dir() {
                                        mail_dirs_to_import.push((acct_id.clone(), cand_canon));
                                    }
                                }
                            }
                        }
                    }
                }
                summary.accounts_imported += 1;
            }
        }

        // Optional historical mail import from profile ImapMail folders or extracted ZIP mbox files
        if include_messages {
            for (aid, dir) in mail_dirs_to_import {
                if let Ok(imp) = self.import_mail_from_path(&dir, Some(&aid), "Thunderbird") {
                    summary.messages_imported += imp.imported;
                }
            }
            if !zip_mailboxes.is_empty() {
                if let Some(aid) = first_imported_acct_id.as_deref() {
                    for (rel_name, bytes) in zip_mailboxes {
                        let tmp = match mail_platform::create_owner_only_temp_file("tmail-tb-mbx", &bytes) {
                            Ok(p) => p,
                            Err(_) => continue,
                        };
                        let low = rel_name.to_ascii_lowercase();
                        let import_path = if low.ends_with(".eml") {
                            let with_ext = tmp.with_extension("eml");
                            if std::fs::rename(&tmp, &with_ext).is_ok() {
                                with_ext
                            } else {
                                tmp
                            }
                        } else if low.ends_with(".mbox") || low.ends_with(".mbx") {
                            let with_ext = tmp.with_extension("mbox");
                            if std::fs::rename(&tmp, &with_ext).is_ok() {
                                with_ext
                            } else {
                                tmp
                            }
                        } else {
                            tmp
                        };
                        let folder_label = rel_name
                            .rsplit('/')
                            .next()
                            .unwrap_or("Thunderbird")
                            .trim_end_matches(".mbox")
                            .trim_end_matches(".eml");
                        if let Ok(imp) = self.import_mail_from_path(&import_path, Some(aid), folder_label) {
                            summary.messages_imported += imp.imported;
                        }
                        mail_platform::secure_remove_temp_file(&import_path);
                    }
                }
            }
        }

        Ok(summary)
    }

    pub fn export_compliance_audit_json(&self, dest_dir: &Path) -> Result<PathBuf, String> {
        std::fs::create_dir_all(dest_dir)
            .map_err(|e| format!("create compliance audit dir {} failed: {e}", dest_dir.display()))?;
        let now_ms = now_epoch_ms();
        let (ledger, quarantine, cursors) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.db.recent_ledger_entries(200).unwrap_or_default(),
                guard.db.list_quarantined_attachments().unwrap_or_default(),
                guard.db.list_sync_cursors().unwrap_or_default(),
            )
        };
        let allowed_count = ledger.iter().filter(|e| e.allowed).count();
        let blocked_count = ledger.len().saturating_sub(allowed_count);
        let eng = self.probe_security_engine_status();
        let sbx = self.probe_sandbox_audit();
        let cursor_summaries: Vec<serde_json::Value> = cursors
            .into_iter()
            .map(|c| {
                serde_json::json!({
                    "account_id": c.account_id,
                    "protocol": c.protocol.as_str(),
                    "last_sync_ms": c.last_sync_ms,
                    "consecutive_failures": c.consecutive_failures,
                    "backoff_active": c.backoff_until_ms > now_ms,
                })
            })
            .collect();
        let report = serde_json::json!({
            "schema": "tmail.compliance.audit.v1",
            "generated_at_ms": now_ms,
            "app_version": CURRENT_APP_VERSION,
            "vault_posture": {
                "mode": self.posture.mode_label,
                "detail": self.posture.detail,
            },
            "enterprise_policy": &self.policy,
            "av_engine": {
                "engine_name": eng.engine_name,
                "available": eng.available,
                "signature_version": eng.signature_version,
                "signature_age_days": eng.signature_age_days,
                "outdated": eng.outdated,
                "detail": eng.detail,
            },
            "sandbox_audit": {
                "platform": sbx.platform,
                "overall_status": format!("{:?}", sbx.overall_status),
                "checks": sbx.checks.iter().map(|c| serde_json::json!({
                    "name": c.name,
                    "passed": c.passed,
                    "detail": c.detail,
                })).collect::<Vec<_>>(),
            },
            "quarantine_count": quarantine.len(),
            "outbound_ledger_summary": {
                "sampled_entries": ledger.len(),
                "allowed_count": allowed_count,
                "blocked_count": blocked_count,
            },
            "sync_cursors": cursor_summaries,
        });
        let path = dest_dir.join(format!("tmail-compliance-audit-{now_ms}.json"));
        let bytes = serde_json::to_vec_pretty(&report)
            .map_err(|e| format!("serialize compliance audit JSON failed: {e}"))?;
        std::fs::write(&path, bytes)
            .map_err(|e| format!("write compliance audit JSON {} failed: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(path)
    }

    pub fn backfill_folder_older(
        &self,
        account_id: &str,
        folder_id: &str,
        page_size: usize,
    ) -> Result<usize, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, _) = self.open_bg_vault()?;
        backfill_older_window(
            &db,
            &connector,
            &self.oauth_key,
            account_id,
            folder_id,
            page_size,
            Duration::from_secs(15),
            now_epoch_ms(),
        )
    }

    pub fn watch_inbox_idle_once(
        &self,
        account_id: &str,
        idle_timeout: Duration,
    ) -> Result<IdleWatchOutcome, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, _) = self.open_bg_vault()?;
        watch_inbox_idle_once(
            &db,
            &connector,
            &self.oauth_key,
            account_id,
            idle_timeout,
            Duration::from_secs(10),
            now_epoch_ms(),
        )
    }

    pub fn ensure_raw_eml_or_fetch(
        &self,
        account_id: &str,
        message_id: &str,
        raw_blob_uuid: Option<&str>,
        uid: Option<u32>,
    ) -> Result<(Vec<u8>, Option<String>), String> {
        if let Some(uuid) = raw_blob_uuid {
            let bytes = self.load_raw_eml(account_id, Some(uuid))?;
            return Ok((bytes, None));
        }
        let _fg_yield = ForegroundYieldGuard::acquire(&self.foreground_yield);
        let (db, blobs) = self.open_bg_vault()?;
        if let Some(jmap_ep) = db.get_jmap_endpoint(account_id)? {
            let blob_id = db
                .get_message_by_id(message_id)?
                .and_then(|m| parse_jmap_message_meta(m.mime_plan_json.as_deref()))
                .and_then(|(_, bid)| bid)
                .ok_or_else(|| "JMAP message missing remote blobId metadata".to_owned())?;
            let connector = StrictTlsConnector::new()?;
            let now_ms = now_epoch_ms();
            let (resolved_ep, auth) = ensure_jmap_session_discovered(
                &db,
                &connector,
                &self.oauth_key,
                &jmap_ep,
                Duration::from_secs(15),
                now_ms,
            )?;
            let (new_uuid, bytes) = fetch_jmap_raw_blob(
                &db,
                &blobs,
                &connector,
                &resolved_ep,
                &blob_id,
                &auth,
                Duration::from_secs(15),
                now_ms,
            )?;
            db.update_message_raw_blob(message_id, &new_uuid, None)?;
            return Ok((bytes, Some(new_uuid)));
        }
        if uid.is_none() {
            return Err("message has no encrypted raw blob UUID".to_owned());
        }
        let connector = StrictTlsConnector::new()?;
        let new_uuid = fetch_message_raw_on_demand(
            &db,
            &blobs,
            &connector,
            &self.oauth_key,
            account_id,
            message_id,
            Duration::from_secs(15),
            now_epoch_ms(),
        )?;
        let bytes = blobs.get_blob(account_id, BlobKind::RawMessage, &new_uuid, None)?;
        Ok((bytes, Some(new_uuid)))
    }

    pub fn sync_stage1_attachments_to_db(
        &self,
        message_id: &str,
        metas: &[AttachmentMeta],
    ) -> Result<usize, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .upsert_worker_attachments(message_id, metas)
    }

    pub fn run_manual_server_search(
        &self,
        account_id: &str,
        folder_id: &str,
        query: &str,
    ) -> Result<Vec<u32>, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, _) = self.open_bg_vault()?;
        manual_server_imap_search(
            &db,
            &connector,
            &self.oauth_key,
            account_id,
            folder_id,
            query,
            Duration::from_secs(15),
            now_epoch_ms(),
        )
    }

    pub fn check_for_updates_now(&self, manifest_url: &str) -> Result<UpdateCheckVerdict, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, _) = self.open_bg_vault()?;
        check_for_updates_https(
            &db,
            &connector,
            manifest_url,
            EMBEDDED_RELEASE_PUBKEY,
            CURRENT_APP_VERSION,
            CURRENT_RELEASE_SEQ,
            Duration::from_secs(15),
            now_epoch_ms(),
        )
    }

    pub fn download_and_verify_update_artifact(
        &self,
        artifact: &UpdateArtifactEntry,
        dest_dir: &Path,
    ) -> Result<PathBuf, String> {
        let connector = StrictTlsConnector::new()?;
        let (db, _) = self.open_bg_vault()?;
        download_and_verify_artifact_https(
            &db,
            &connector,
            artifact,
            EMBEDDED_RELEASE_PUBKEY,
            dest_dir,
            Duration::from_secs(60),
            now_epoch_ms(),
        )
    }

    pub fn add_composite_remote_whitelist(
        &self,
        sender_key: &str,
        url_or_origin: &str,
    ) -> Result<RemoteWhitelistRule, String> {
        let rule = build_composite_whitelist_rule(sender_key, url_or_origin, now_epoch_ms())?;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .add_remote_whitelist_rule(&rule)?;
        Ok(rule)
    }

    pub fn list_remote_whitelist(&self) -> Result<Vec<RemoteWhitelistRule>, String> {
        self.with_readonly_db(|db| db.list_remote_whitelist_rules())
    }

    pub fn remove_remote_whitelist(&self, id: &str) -> Result<(), String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .remove_remote_whitelist_rule(id)
    }

    pub fn clear_outbound_ledger(&self) -> Result<(), String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .clear_outbound_ledger()
    }

    pub fn whitelisted_urls_for_sender(
        &self,
        sender_address: &str,
        urls: &[String],
    ) -> Result<Vec<String>, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sender_lower = sender_address.trim().to_ascii_lowercase();
        let domain = sender_lower
            .split_once('@')
            .map(|(_, d)| d)
            .unwrap_or("");
        let keys: Vec<&str> = if domain.is_empty() {
            vec![sender_lower.as_str()]
        } else {
            vec![sender_lower.as_str(), domain]
        };
        let mut allowed = Vec::new();
        for u in urls {
            if is_url_whitelisted_for_sender(&guard.db, &keys, u).unwrap_or(false) {
                allowed.push(u.clone());
            }
        }
        Ok(allowed)
    }

    pub fn fetch_remote_images(&self, urls: &[String]) -> Result<RemoteFetchSummary, String> {
        if self.policy.lock_remote_content_blocked {
            return Err(
                "Blocked by Enterprise Policy (lock_remote_content_blocked = true)".to_owned(),
            );
        }
        let connector = StrictTlsConnector::new_without_session_resumption()?;
        let (db, _) = self.open_bg_vault()?;
        Ok(fetch_remote_images_with_policy(
            &db,
            &connector,
            &self.decode_sem,
            urls,
            &self.policy,
            now_epoch_ms(),
        ))
    }

    pub fn list_quarantined_attachments(&self) -> Result<Vec<QuarantineEntry>, String> {
        self.with_readonly_db(|db| db.list_quarantined_attachments())
    }

    pub fn delete_quarantined_item(&self, attachment_id: &str) -> Result<bool, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(blob_uuid) = guard.db.delete_quarantined_attachment(attachment_id)? else {
            return Ok(false);
        };
        let _ = guard.blobs.delete_blob(None, BlobKind::Quarantine, &blob_uuid);
        Ok(true)
    }

    pub fn export_quarantined_forensic(
        &self,
        attachment_id: &str,
        dest_dir: &Path,
        forensic_mode_unlocked: bool,
        secondary_confirmed: bool,
    ) -> Result<ForensicExportReceipt, String> {
        if self.policy.forbid_forensic_quarantine_export {
            return Err(
                "Forensic quarantine export is forbidden by Enterprise Policy (forbid_forensic_quarantine_export = true)."
                    .to_owned(),
            );
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (att, account_id) = guard
            .db
            .get_attachment_with_account(attachment_id)?
            .ok_or_else(|| "Attachment record not found".to_owned())?;
        let uuid = att
            .blob_uuid
            .as_deref()
            .ok_or_else(|| "Quarantined attachment has no encrypted blob on disk".to_owned())?;
        let expected_sha = att
            .sha256_hex
            .as_deref()
            .ok_or_else(|| "Quarantined attachment missing expected SHA-256 digest".to_owned())?;
        let plaintext = guard.blobs.get_blob(
            &account_id,
            BlobKind::Quarantine,
            uuid,
            Some(expected_sha),
        )?;
        export_quarantined_forensic(
            dest_dir,
            &att.filename,
            &plaintext,
            expected_sha,
            forensic_mode_unlocked,
            secondary_confirmed,
        )
    }

    /// Builds the active `ScannerConfig` from persisted user settings (e.g. optional custom CLI AV path).
    pub fn scanner_config(&self) -> ScannerConfig {
        let settings = self.load_settings();
        let custom_cli_override = settings
            .custom_av_cli_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        ScannerConfig {
            clamav_override: custom_cli_override
                .as_ref()
                .filter(|p| mail_security::scanner::is_clamscan_binary(p))
                .cloned(),
            custom_cli_override,
            ..ScannerConfig::default()
        }
    }

    /// Returns the portable ClamAV installation directory inside Tmail's install folder.
    pub fn default_clamav_dir_display(&self) -> String {
        default_clamav_install_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "<install_dir>/clamav".to_owned())
    }

    /// Returns the active portable ClamAV directory when configured or present in install dir.
    pub fn resolved_clamav_dir(&self) -> Option<PathBuf> {
        let settings = self.load_settings();
        if let Some(p) = settings
            .custom_av_cli_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| mail_security::scanner::is_clamscan_binary(p))
        {
            if let Some(dir) = p.parent() {
                if portable_freshclam_binary(dir).exists() {
                    return Some(dir.to_path_buf());
                }
            }
        }
        let default_dir = default_clamav_install_dir().ok()?;
        portable_freshclam_binary(&default_dir)
            .exists()
            .then_some(default_dir)
    }

    /// Stage 1 of silent portable ClamAV install: downloads & SHA-256 verifies the official
    /// Windows portable archive into `<install_dir>/clamav`, writes `freshclam.conf`, and saves
    /// `custom_av_cli_path` in SQLCipher. On Unix, reuses an existing system `clamscan` if found.
    pub fn install_portable_clamav_stage1(&self) -> Result<ClamAvInstallStageReceipt, String> {
        let install_dir = default_clamav_install_dir()?;
        if !cfg!(target_os = "windows") {
            if let Some(sys_bin) = detect_system_clamscan() {
                let mut settings = self.load_settings();
                settings.custom_av_cli_path = Some(sys_bin.display().to_string());
                self.save_settings(&settings)?;
                return Err(format!(
                    "LINUX_SYSTEM_CLAMAV:{}",
                    sys_bin.display()
                ));
            }
            return Err(
                "One-click portable ClamAV ZIP is published for Windows x64; on Linux please install via package manager (e.g. `sudo apt install clamav clamav-freshclam`)."
                    .to_owned(),
            );
        }
        let transport = self.load_network_transport_config();
        let proxy_pw = transport.proxy_password.as_ref().map(|s| s.as_str());
        let connector = StrictTlsConnector::new()?;
        let (db, _) = self.open_bg_vault()?;
        let receipt = install_portable_clamav_stage1(
            &db,
            &connector,
            &install_dir,
            &transport.proxy,
            proxy_pw,
            CLAMAV_DOWNLOAD_TIMEOUT,
            now_epoch_ms(),
        )?;
        let mut settings = self.load_settings();
        settings.custom_av_cli_path = Some(receipt.clamscan_path.display().to_string());
        self.save_settings(&settings)?;
        Ok(receipt)
    }

    /// Runs `freshclam` silently to download/update ClamAV signature files in `<clamav_dir>/database`.
    pub fn update_clamav_signatures(&self) -> Result<(String, EngineProbeStatus), String> {
        let clamav_dir = self
            .resolved_clamav_dir()
            .ok_or_else(|| "Portable ClamAV (freshclam) is not installed yet.".to_owned())?;
        let transport = self.load_network_transport_config();
        let proxy_pw = transport.proxy_password.as_ref().map(|s| s.as_str());
        let summary_res = run_freshclam_update(
            &clamav_dir,
            &transport.proxy,
            proxy_pw,
            FRESHCLAM_TIMEOUT,
        );
        if let Ok((db, _)) = self.open_bg_vault() {
            let (reason, allowed) = match &summary_res {
                Ok(_) => ("ClamAV freshclam signature update".to_owned(), true),
                Err(e) => (format!("ClamAV freshclam signature update failed: {e}"), false),
            };
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_epoch_ms(),
                category: EgressCategory::ManualUpdateCheck,
                target_host: "database.clamav.net".to_owned(),
                reason,
                bytes_sent: 0,
                allowed,
            });
        }
        let summary = summary_res?;
        // Ensure custom_av_cli_path points at portable clamscan if not yet set.
        let cs = portable_clamscan_binary(&clamav_dir);
        if cs.exists() {
            let mut settings = self.load_settings();
            if settings.custom_av_cli_path.as_deref().is_none_or(|s| s.trim().is_empty()) {
                settings.custom_av_cli_path = Some(cs.display().to_string());
                let _ = self.save_settings(&settings);
            }
        }
        let status = self.probe_security_engine_status();
        Ok((summary, status))
    }

    /// Ensures an attachment has its real encrypted `BlobKind::Attachment` payload on disk
    /// by extracting it from the message's encrypted `raw_eml` inside the OS-sandboxed worker.
    /// Never fabricates placeholder bytes.
    pub fn ensure_attachment_blob_materialized(
        &self,
        attachment_id: &str,
    ) -> Result<(AttachmentRecord, String, Vec<u8>), String> {
        let (att, account_id, raw_blob_uuid, msg_id) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let (att, account_id) = guard
                .db
                .get_attachment_with_account(attachment_id)?
                .ok_or_else(|| "Attachment record not found".to_owned())?;
            let blob_kind = if att.quarantined {
                BlobKind::Quarantine
            } else {
                BlobKind::Attachment
            };
            if let Some(uuid) = att.blob_uuid.as_deref() {
                let bytes =
                    guard
                        .blobs
                        .get_blob(&account_id, blob_kind, uuid, att.sha256_hex.as_deref())?;
                return Ok((att, account_id, bytes));
            }
            let raw_uuid = guard
                .db
                .get_message_by_id(&att.message_id)?
                .and_then(|m| m.raw_blob_uuid);
            let msg_id = att.message_id.clone();
            (att, account_id, raw_uuid, msg_id)
        };

        let raw_eml = self
            .load_raw_eml(&account_id, raw_blob_uuid.as_deref())
            .map_err(|_| {
                "Attachment payload is not downloaded locally yet; please sync the message body first."
                    .to_owned()
            })?;

        let extracted = crate::worker_client::extract_attachments_sandboxed(&raw_eml, &[])?;
        if extracted.is_empty() {
            return Err("No attachment payload found inside message MIME structure.".to_owned());
        }

        let mut matched_bytes: Option<Vec<u8>> = None;
        let mut updated_att = att.clone();
        let saw_truncated = extracted.iter().any(|it| it.truncated_or_skipped);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let existing_atts = guard.db.list_attachments(&msg_id).unwrap_or_default();
        let matches = match_extracted_attachments_to_records(&msg_id, &existing_atts, &extracted);
        for (item, rec_idx_opt) in extracted.into_iter().zip(matches) {
            if item.truncated_or_skipped || item.bytes.is_empty() {
                continue;
            }
            let Some(rec_idx) = rec_idx_opt else {
                continue;
            };
            let rec = &existing_atts[rec_idx];
            if rec.blob_uuid.is_some() && rec.id != att.id {
                continue;
            }
            let digest = mail_security::scanner::sha256_hex(&item.bytes);
            let receipt = guard
                .blobs
                .put_blob(&account_id, BlobKind::Attachment, &item.bytes)?;
            let upgraded_name = if is_placeholder_attachment_name(&rec.filename)
                && !is_placeholder_attachment_name(&item.filename)
            {
                Some(item.filename.as_str())
            } else {
                None
            };
            guard.db.update_attachment_blob_and_meta(
                &rec.id,
                &receipt.uuid,
                &digest,
                item.bytes.len() as u64,
                upgraded_name,
            )?;
            if rec.id == att.id {
                updated_att.blob_uuid = Some(receipt.uuid);
                updated_att.sha256_hex = Some(digest);
                updated_att.size_bytes = item.bytes.len() as u64;
                if let Some(n) = upgraded_name {
                    updated_att.filename = n.to_owned();
                }
                matched_bytes = Some(item.bytes);
            }
        }
        drop(guard);

        match matched_bytes {
            Some(bytes) => Ok((updated_att, account_id, bytes)),
            None if saw_truncated => Err(
                "Attachment payload exceeded the sandbox frame cap (25 MiB per file / 32 MiB total)."
                    .to_owned(),
            ),
            None => Err(
                "Attachment payload could not be matched inside message MIME structure.".to_owned(),
            ),
        }
    }

    pub fn scan_attachment_now(&self, attachment_id: &str) -> Result<AttachmentScanReport, String> {
        let (att, account_id, bytes) = self.ensure_attachment_blob_materialized(attachment_id)?;
        let cfg = self.scanner_config();
        let report = scan_attachment_bytes(&att.filename, &bytes, &cfg);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_quarantined = report.state == ScanState::Infected;
        let mut final_blob_uuid = att.blob_uuid.clone();
        if now_quarantined && !att.quarantined {
            let q_receipt = guard
                .blobs
                .put_blob(&account_id, BlobKind::Quarantine, &bytes)?;
            if let Some(old_uuid) = att.blob_uuid.as_deref() {
                let _ = guard
                    .blobs
                    .delete_blob(Some(&account_id), BlobKind::Attachment, old_uuid);
            }
            final_blob_uuid = Some(q_receipt.uuid);
        }

        guard.db.update_attachment_scan_result(
            &att.id,
            report.state,
            now_quarantined,
            final_blob_uuid.as_deref(),
            Some(&report.sha256_hex),
            report.engine_name.as_deref(),
            report.signature_version.as_deref(),
            report.threat_name.as_deref(),
            Some(&report.detail),
            report.scanned_at_ms,
        )?;
        Ok(report)
    }

    pub fn evaluate_attachment_open(&self, attachment_id: &str) -> Result<OpenPolicyDecision, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (att, account_id) = guard
            .db
            .get_attachment_with_account(attachment_id)?
            .ok_or_else(|| "Attachment record not found".to_owned())?;
        let bytes = if !att.quarantined {
            match att.blob_uuid.as_deref() {
                Some(uuid) => guard
                    .blobs
                    .get_blob(&account_id, BlobKind::Attachment, uuid, att.sha256_hex.as_deref())
                    .unwrap_or_default(),
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        Ok(evaluate_open_policy(&att.filename, &bytes, att.scan_state))
    }

    pub fn evaluate_attachment_forward(&self, scan_state: ScanState) -> ForwardAttachmentDecision {
        evaluate_forward_policy(scan_state)
    }

    pub fn probe_security_engine_status(&self) -> EngineProbeStatus {
        probe_engine_status(&self.scanner_config())
    }

    pub fn probe_sandbox_audit(&self) -> SandboxAuditReport {
        probe_sandbox_audit()
    }

    pub fn run_eicar_self_test(&self) -> AttachmentScanReport {
        run_eicar_self_test(&self.scanner_config())
    }

    pub fn verify_dkim_manually(
        &self,
        account_id: &str,
        raw_blob_uuid: Option<&str>,
    ) -> Result<ManualDkimReport, String> {
        let raw_eml = self.load_raw_eml(account_id, raw_blob_uuid)?;
        let resolvers = mail_platform::detect_system_dns_servers();
        let transport = self.load_network_transport_config();
        let report = verify_dkim_with_network(
            &raw_eml,
            &resolvers,
            &transport.without_egress_sink(),
            std::time::Duration::from_secs(4),
        );
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.db.record_ledger_entry(&report.to_ledger_entry())?;
        Ok(report)
    }

    pub fn load_settings(&self) -> AppSettingsRecord {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .load_app_settings()
            .unwrap_or_default()
    }

    pub fn save_settings(&self, settings: &AppSettingsRecord) -> Result<(), String> {
        let res = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .save_app_settings(settings, now_epoch_ms());
        if res.is_ok() {
            set_global_network_transport(self.load_network_transport_config());
        }
        res
    }

    /// Builds a deadlock-free egress sink that writes custom DNS (`PlainUdp`/`DoT`/`DoH`)
    /// and proxy tunnel failures using a short-lived independent SQLCipher connection.
    fn make_network_egress_sink(&self) -> mail_protocol::network::NetworkEgressSink {
        let db_path = self.db_path.clone();
        let db_key = Arc::clone(&self.db_key);
        Arc::new(move |cat, host, reason, bytes_sent, allowed| {
            if let Ok(db) = MailDatabase::open_encrypted(&db_path, &db_key) {
                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_epoch_ms(),
                    category: cat,
                    target_host: host.to_owned(),
                    reason: reason.to_owned(),
                    bytes_sent,
                    allowed,
                });
            }
        })
    }

    /// Loads global proxy + DNS config together with the AEAD-decrypted proxy password.
    pub fn load_network_transport_config(&self) -> NetworkTransportConfig {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let settings = guard.db.load_app_settings().unwrap_or_default();
        let proxy_password = guard
            .db
            .load_app_secret(&self.oauth_key, "global_proxy_password")
            .ok()
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|s| !s.is_empty());
        drop(guard);
        NetworkTransportConfig::new(settings.proxy, proxy_password, settings.dns)
            .with_egress_sink(self.make_network_egress_sink())
    }

    /// AEAD-seals the global proxy password into `app_secrets` and refreshes runtime transport.
    pub fn save_proxy_password(&self, password: &str) -> Result<(), String> {
        let mut settings = self.load_settings();
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if password.is_empty() {
                guard.db.delete_app_secret("global_proxy_password")?;
                settings.proxy.has_password = false;
            } else {
                guard.db.store_app_secret(
                    &self.oauth_key,
                    "global_proxy_password",
                    password.as_bytes(),
                    now_epoch_ms(),
                )?;
                settings.proxy.has_password = true;
            }
            guard.db.save_app_settings(&settings, now_epoch_ms())?;
        }
        set_global_network_transport(self.load_network_transport_config());
        Ok(())
    }

    /// Tests global proxy connectivity (e.g. against `cloudflare.com:443`) and logs to ledger.
    pub fn test_proxy_now(&self, cfg_override: Option<NetworkTransportConfig>) -> Result<u64, String> {
        let cfg = cfg_override.unwrap_or_else(|| self.load_network_transport_config());
        let clean = cfg.without_egress_sink();
        let target = format!("{}:{}", cfg.proxy.host, cfg.proxy.port);
        let res = test_proxy_connectivity(&clean, "cloudflare.com", 443, Duration::from_secs(6));
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &res {
            Ok(ms) => {
                let _ = guard.db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_epoch_ms(),
                    category: EgressCategory::DnsAndProxy,
                    target_host: target,
                    reason: format!("Proxy connectivity test ({:?}, {ms}ms)", cfg.proxy.mode),
                    bytes_sent: 0,
                    allowed: true,
                });
            }
            Err(err) => {
                let _ = guard.db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_epoch_ms(),
                    category: EgressCategory::DnsAndProxy,
                    target_host: target,
                    reason: format!("Proxy connectivity test failed ({:?}): {err}", cfg.proxy.mode),
                    bytes_sent: 0,
                    allowed: false,
                });
            }
        }
        res
    }

    /// Tests configured DNS resolution (`example.com`) and logs to ledger.
    pub fn test_dns_now(
        &self,
        cfg_override: Option<NetworkTransportConfig>,
    ) -> Result<(Vec<String>, u64, String), String> {
        let cfg = cfg_override.unwrap_or_else(|| self.load_network_transport_config());
        let clean = cfg.without_egress_sink();
        let res = test_dns_resolution(&clean, "example.com", Duration::from_secs(6));
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &res {
            Ok(ok) => {
                let _ = guard.db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_epoch_ms(),
                    category: EgressCategory::DnsAndProxy,
                    target_host: ok.2.clone(),
                    reason: format!("DNS resolver test ({}ms, {} addr)", ok.1, ok.0.len()),
                    bytes_sent: 0,
                    allowed: true,
                });
            }
            Err(err) => {
                let target = if cfg.dns.servers.is_empty() {
                    format!("{:?}", cfg.dns.mode)
                } else {
                    cfg.dns.servers.join(",")
                };
                let _ = guard.db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_epoch_ms(),
                    category: EgressCategory::DnsAndProxy,
                    target_host: target,
                    reason: format!("DNS resolver test failed: {err}"),
                    bytes_sent: 0,
                    allowed: false,
                });
            }
        }
        res
    }

    pub fn list_pgp_keys(&self) -> Result<Vec<PgpKeyRecord>, String> {
        self.with_readonly_db(|db| db.list_pgp_keys())
    }

    pub fn generate_account_pgp_key(
        &self,
        account_id: &str,
        email: &str,
    ) -> Result<PgpKeyRecord, String> {
        let now_ms = now_epoch_ms();
        let generated = generate_keypair(email, now_ms)?;
        let mut secret_json = serde_json::to_vec(&generated.secret)
            .map_err(|e| format!("serialize generated OpenPGP secret failed: {e}"))?;
        let rec = PgpKeyRecord {
            id: next_unique_id("pgp"),
            account_id: account_id.to_owned(),
            email: generated.email.clone(),
            fingerprint_hex: generated.fingerprint_hex.clone(),
            algorithm: generated.algorithm.clone(),
            public_key_armor: generated.public_armor.clone(),
            has_private_key: true,
            created_at_ms: now_ms,
        };
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let store_res = guard
            .db
            .store_pgp_key(&self.oauth_key, &rec, Some(&secret_json));
        secret_json.fill(0);
        store_res?;
        Ok(rec)
    }

    pub fn import_contact_pgp_public_key(
        &self,
        account_id: &str,
        armor: &str,
    ) -> Result<PgpKeyRecord, String> {
        let bundle = parse_public_key_armor(armor)?;
        let now_ms = now_epoch_ms();
        let rec = PgpKeyRecord {
            id: next_unique_id("pgp-pub"),
            account_id: account_id.to_owned(),
            email: bundle.email,
            fingerprint_hex: bundle.fingerprint_hex,
            algorithm: bundle.algorithm,
            public_key_armor: armor.trim().to_owned(),
            has_private_key: false,
            created_at_ms: now_ms,
        };
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.db.store_pgp_key(&self.oauth_key, &rec, None)?;
        Ok(rec)
    }

    pub fn delete_pgp_key(&self, key_id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_pgp_key(key_id)
    }

    pub fn decrypt_and_rescan_message(
        &self,
        account_id: &str,
        message_id: &str,
        raw_blob_uuid: Option<&str>,
    ) -> Result<DecryptedMailReport, String> {
        let raw_eml = self.load_raw_eml(account_id, raw_blob_uuid)?;
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let keys = guard.db.list_pgp_keys()?;
        let trusted_pubs: Vec<String> = keys
            .iter()
            .map(|k| k.public_key_armor.clone())
            .collect();

        // Try matching account private keys first, then any private key in the keyring.
        let mut private_candidates: Vec<&PgpKeyRecord> = keys
            .iter()
            .filter(|k| k.has_private_key && k.account_id == account_id)
            .collect();
        for k in keys.iter().filter(|k| k.has_private_key && k.account_id != account_id) {
            private_candidates.push(k);
        }
        if private_candidates.is_empty() {
            return Err("No private OpenPGP key found in keyring. Generate an account key in Security Center -> Keys.".to_owned());
        }

        let scanner_cfg = ScannerConfig::default();
        let mut decrypted: Option<DecryptedMailReport> = None;
        let mut last_err = String::new();
        for cand in private_candidates {
            let Some(secret_bytes) = guard
                .db
                .load_pgp_secret_bytes(&self.oauth_key, &cand.fingerprint_hex)?
            else {
                continue;
            };
            let secret: PgpSecretKeyBundle = serde_json::from_slice(&secret_bytes)
                .map_err(|e| format!("corrupt sealed OpenPGP key material: {e}"))?;
            match decrypt_and_verify_with_rescan(&secret, &trusted_pubs, &raw_eml, &scanner_cfg) {
                Ok(rep) => {
                    decrypted = Some(rep);
                    break;
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        let report = decrypted.ok_or_else(|| {
            if last_err.is_empty() {
                "Failed to decrypt PGP/MIME message with available account keys.".to_owned()
            } else {
                last_err
            }
        })?;

        // Mandatory post-decryption attachment re-scan persistence: any Infected
        // decrypted attachment is sealed directly into BlobKind::Quarantine.
        Self::persist_decrypted_attachments(
            &guard,
            account_id,
            message_id,
            "pgp",
            &report.attachments,
        )?;

        Ok(report)
    }

    fn persist_decrypted_attachments(
        guard: &VaultInner,
        account_id: &str,
        message_id: &str,
        prefix: &str,
        attachments: &[mail_security::openpgp::DecryptedScannedAttachment],
    ) -> Result<(), String> {
        if attachments.is_empty() {
            return Ok(());
        }
        let mut att_records = Vec::with_capacity(attachments.len());
        for (idx, att) in attachments.iter().enumerate() {
            let is_quarantined =
                att.must_quarantine || att.scan_report.state == ScanState::Infected;
            let kind = if is_quarantined {
                BlobKind::Quarantine
            } else {
                BlobKind::Attachment
            };
            let receipt = guard.blobs.put_blob(account_id, kind, &att.bytes)?;
            let has_bidi = att.filename.chars().any(|c| {
                matches!(
                    c,
                    '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
                )
            });
            let part_id = format!("{prefix}-{idx}");
            att_records.push(AttachmentRecord {
                id: format!("{message_id}-{part_id}"),
                message_id: message_id.to_owned(),
                part_id,
                filename: att.filename.clone(),
                mime_type: att.mime_type.clone(),
                size_bytes: att.bytes.len() as u64,
                has_bidi_override: has_bidi,
                scan_state: att.scan_report.state,
                blob_uuid: Some(receipt.uuid),
                sha256_hex: Some(att.scan_report.sha256_hex.clone()),
                quarantined: is_quarantined,
                scan_engine: att.scan_report.engine_name.clone(),
                scan_signature_version: att.scan_report.signature_version.clone(),
                scan_threat_name: att.scan_report.threat_name.clone(),
                scan_detail: Some(att.scan_report.detail.clone()),
                scanned_at_ms: Some(att.scan_report.scanned_at_ms),
            });
        }
        guard.db.upsert_attachments(&att_records)?;
        Ok(())
    }

    pub fn list_smime_certs(&self) -> Result<Vec<SmimeCertRecord>, String> {
        self.with_readonly_db(|db| db.list_smime_certs())
    }

    pub fn generate_account_smime_cert(
        &self,
        account_id: &str,
        email: &str,
        common_name: &str,
    ) -> Result<SmimeCertRecord, String> {
        let now_ms = now_epoch_ms();
        let gen = generate_smime_identity(email, common_name, now_ms)?;
        let mut secret_json = serde_json::to_vec(&gen.secret)
            .map_err(|e| format!("serialize S/MIME secret failed: {e}"))?;
        let rec = SmimeCertRecord {
            id: next_unique_id("smime"),
            account_id: account_id.to_owned(),
            email: gen.parsed.email.clone(),
            subject_cn: gen.parsed.subject_cn.clone(),
            issuer_cn: gen.parsed.issuer_cn.clone(),
            serial_hex: gen.parsed.serial_hex.clone(),
            fingerprint_sha256: gen.parsed.fingerprint_sha256.clone(),
            algorithm: gen.parsed.algorithm.clone(),
            cert_pem: gen.cert_pem.clone(),
            has_private_key: true,
            not_before_ms: gen.parsed.not_before_ms,
            not_after_ms: gen.parsed.not_after_ms,
            trusted: true,
            created_at_ms: now_ms,
        };
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let res = guard
            .db
            .store_smime_cert(&self.oauth_key, &rec, Some(&secret_json));
        secret_json.fill(0);
        res?;
        Ok(rec)
    }

    pub fn import_contact_smime_cert(
        &self,
        account_id: &str,
        pem: &str,
    ) -> Result<SmimeCertRecord, String> {
        let now_ms = now_epoch_ms();
        let parsed = parse_x509_cert_pem(pem, now_ms)?;
        let rec = SmimeCertRecord {
            id: next_unique_id("smime-pub"),
            account_id: account_id.to_owned(),
            email: parsed.email,
            subject_cn: parsed.subject_cn,
            issuer_cn: parsed.issuer_cn,
            serial_hex: parsed.serial_hex,
            fingerprint_sha256: parsed.fingerprint_sha256,
            algorithm: parsed.algorithm,
            cert_pem: pem.trim().to_owned(),
            has_private_key: false,
            not_before_ms: parsed.not_before_ms,
            not_after_ms: parsed.not_after_ms,
            trusted: true,
            created_at_ms: now_ms,
        };
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .store_smime_cert(&self.oauth_key, &rec, None)?;
        Ok(rec)
    }

    pub fn delete_smime_cert(&self, cert_id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_smime_cert(cert_id)
    }

    pub fn decrypt_and_verify_smime_message(
        &self,
        account_id: &str,
        message_id: &str,
        raw_blob_uuid: Option<&str>,
    ) -> Result<DecryptedMailReport, String> {
        let raw_eml = self.load_raw_eml(account_id, raw_blob_uuid)?;
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let certs = guard.db.list_smime_certs()?;
        let trusted_pems: Vec<String> = certs
            .iter()
            .filter(|c| c.trusted)
            .map(|c| c.cert_pem.clone())
            .collect();
        let mut priv_cands: Vec<&SmimeCertRecord> = certs
            .iter()
            .filter(|c| c.has_private_key && c.account_id == account_id)
            .collect();
        for c in certs.iter().filter(|c| c.has_private_key && c.account_id != account_id) {
            priv_cands.push(c);
        }
        if priv_cands.is_empty() {
            return Err("No private S/MIME certificate found in store. Generate one in Security Center -> Keys & Certs.".to_owned());
        }
        let now_ms = now_epoch_ms();
        let cfg = ScannerConfig::default();
        let mut decrypted = None;
        let mut last_err = String::new();
        for cand in priv_cands {
            let Some(secret_bytes) = guard
                .db
                .load_smime_secret_bytes(&self.oauth_key, &cand.fingerprint_sha256)?
            else {
                continue;
            };
            let secret: SmimeSecretKeyBundle = serde_json::from_slice(&secret_bytes)
                .map_err(|e| format!("corrupt sealed S/MIME key bundle: {e}"))?;
            match decrypt_and_verify_smime_with_rescan(
                &secret,
                &trusted_pems,
                &raw_eml,
                &cfg,
                now_ms,
            ) {
                Ok(rep) => {
                    decrypted = Some(rep);
                    break;
                }
                Err(e) => last_err = e,
            }
        }
        let report = decrypted.ok_or_else(|| {
            if last_err.is_empty() {
                "Failed to decrypt S/MIME message with available certificates.".to_owned()
            } else {
                last_err
            }
        })?;
        Self::persist_decrypted_attachments(
            &guard,
            account_id,
            message_id,
            "smime",
            &report.attachments,
        )?;
        Ok(report)
    }

    pub fn load_pdf_bytes_for_preview(
        &self,
        message_id: &str,
        part_id: &str,
    ) -> Result<(String, Vec<u8>), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let att_id = format!("{message_id}-{part_id}");
        let (att, account_id) = guard
            .db
            .get_attachment_with_account(&att_id)?
            .ok_or_else(|| "Attachment record not found".to_owned())?;
        if att.quarantined || att.scan_state == ScanState::Infected {
            return Err("Blocked: Infected/Quarantined PDF cannot be previewed".to_owned());
        }
        let bytes = match att.blob_uuid.as_deref() {
            Some(uuid) => guard
                .blobs
                .get_blob(&account_id, BlobKind::Attachment, uuid, att.sha256_hex.as_deref())?,
            None => {
                return Err(
                    "PDF attachment payload is not downloaded locally yet.".to_owned(),
                );
            }
        };
        Ok((att.filename, bytes))
    }

    /// Loads decrypted plaintext attachment bytes for user-initiated "Save As" export.
    /// Rejects `Infected`/quarantined attachments so they must go through Security Center forensic export.
    pub fn load_attachment_bytes_for_save(
        &self,
        message_id: &str,
        part_id: &str,
    ) -> Result<(String, Vec<u8>, ScanState), String> {
        let att_id = format!("{message_id}-{part_id}");
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let (att, _) = guard
                .db
                .get_attachment_with_account(&att_id)?
                .ok_or_else(|| "Attachment record not found".to_owned())?;
            if att.quarantined || att.scan_state == ScanState::Infected {
                return Err(
                    "Blocked: Infected/Quarantined attachment cannot be saved directly (use Security Center forensic export)."
                        .to_owned(),
                );
            }
        }
        let (att, _account_id, bytes) = self.ensure_attachment_blob_materialized(&att_id)?;
        if att.quarantined || att.scan_state == ScanState::Infected {
            return Err(
                "Blocked: Infected/Quarantined attachment cannot be saved directly (use Security Center forensic export)."
                    .to_owned(),
            );
        }
        Ok((att.filename, bytes, att.scan_state))
    }

    pub fn assess_message_spam(
        &self,
        msg: &MessageRecord,
        body_text: &str,
    ) -> Result<SpamAssessment, String> {
        let tokens = tokenize_for_spam(
            &msg.sender_address,
            &msg.subject,
            body_text,
            msg.spf_pass,
            msg.dkim_pass,
            msg.dmarc_pass,
        );
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let counts = guard.db.lookup_spam_token_counts(&tokens)?;
        let stats = guard.db.load_spam_model_stats()?;
        let rules = guard.db.list_spam_rules()?;
        Ok(score_message_spam(
            &msg.sender_address,
            &tokens,
            &counts,
            stats,
            &rules,
        ))
    }

    pub fn train_message_spam_feedback(
        &self,
        msg: &MessageRecord,
        body_text: &str,
        is_spam: bool,
    ) -> Result<SpamModelStats, String> {
        let tokens = tokenize_for_spam(
            &msg.sender_address,
            &msg.subject,
            body_text,
            msg.spf_pass,
            msg.dkim_pass,
            msg.dmarc_pass,
        );
        let target_role = if is_spam { "spam" } else { "inbox" };
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let resolved_target =
            Self::resolve_target_folder_id(&guard.db, &msg.account_id, target_role);
        let stats = guard.db.record_spam_training_tokens(&tokens, is_spam)?;
        let _ = guard.db.move_message_to_folder(&msg.id, &resolved_target)?;
        Ok(stats)
    }

    pub fn load_spam_model_stats(&self) -> Result<SpamModelStats, String> {
        self.with_readonly_db(|db| db.load_spam_model_stats())
    }

    pub fn reset_spam_model(&self) -> Result<(), String> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).db.reset_spam_model()
    }

    pub fn add_spam_rule(&self, kind: SpamRuleKind, pattern: &str) -> Result<SpamRuleRecord, String> {
        let clean = pattern.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return Err("Spam rule pattern cannot be empty".to_owned());
        }
        let rec = SpamRuleRecord {
            id: next_unique_id("srule"),
            kind,
            pattern: clean,
            created_at_ms: now_epoch_ms(),
        };
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .upsert_spam_rule(&rec)?;
        Ok(rec)
    }

    pub fn list_spam_rules(&self) -> Result<Vec<SpamRuleRecord>, String> {
        self.with_readonly_db(|db| db.list_spam_rules())
    }

    pub fn delete_spam_rule(&self, rule_id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_spam_rule(rule_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_encrypted_draft(
        &self,
        draft_id: Option<&str>,
        account_id: &str,
        reply_to_message_id: Option<&str>,
        in_reply_to: Option<&str>,
        references_header: Option<&str>,
        to: &[String],
        cc: &[String],
        bcc: &[String],
        subject: &str,
        body_mode: ComposeBodyMode,
        body_text: &str,
        attachments: &[DraftAttachmentEntry],
        utc_date: bool,
        strip_exif_default: bool,
    ) -> Result<DraftRecord, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_ms = now_epoch_ms();
        let receipt = guard
            .blobs
            .put_blob(account_id, BlobKind::Draft, body_text.as_bytes())?;
        let id = draft_id
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| next_unique_id("draft"));

        // Clean previous body blob when overwriting an existing draft ID.
        if let Ok(existing) = guard.db.list_drafts(Some(account_id)) {
            if let Some(prev) = existing.into_iter().find(|d| d.id == id) {
                if let Some(old_uuid) = prev.body_blob_uuid {
                    let _ = guard
                        .blobs
                        .delete_blob(Some(account_id), BlobKind::Draft, &old_uuid);
                }
            }
        }

        let draft = DraftRecord {
            id,
            account_id: account_id.to_owned(),
            reply_to_message_id: reply_to_message_id.map(str::to_owned),
            in_reply_to: in_reply_to.map(str::to_owned),
            references_header: references_header.map(str::to_owned),
            to_json: serde_json::to_string(to).unwrap_or_else(|_| "[]".to_owned()),
            cc_json: serde_json::to_string(cc).unwrap_or_else(|_| "[]".to_owned()),
            bcc_json: serde_json::to_string(bcc).unwrap_or_else(|_| "[]".to_owned()),
            subject: subject.to_owned(),
            body_mode,
            body_blob_uuid: Some(receipt.uuid),
            attachments_json: serde_json::to_string(attachments)
                .unwrap_or_else(|_| "[]".to_owned()),
            utc_date,
            strip_exif_default,
            updated_at_ms: now_ms,
        };
        guard.db.upsert_draft(&draft)?;
        Ok(draft)
    }

    pub fn load_draft_body(&self, draft: &DraftRecord) -> Result<String, String> {
        let Some(uuid) = draft.body_blob_uuid.as_deref() else {
            return Ok(String::new());
        };
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = guard
            .blobs
            .get_blob(&draft.account_id, BlobKind::Draft, uuid, None)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn list_drafts(&self, account_id: Option<&str>) -> Result<Vec<DraftRecord>, String> {
        self.with_readonly_db(|db| db.list_drafts(account_id))
    }

    pub fn delete_draft(&self, draft_id: &str) -> Result<(), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((acct_id, blob_uuid)) = guard.db.delete_draft(draft_id)? {
            let _ = guard
                .blobs
                .delete_blob(Some(&acct_id), BlobKind::Draft, &blob_uuid);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_composed_email(
        &self,
        draft_id: Option<&str>,
        account_id: &str,
        from_email: &str,
        to: &[String],
        cc: &[String],
        bcc: &[String],
        subject: &str,
        body_mode: ComposeBodyMode,
        body_text: &str,
        in_reply_to: Option<&str>,
        references: Option<&str>,
        attachments: &[ComposeAttachmentInput],
        confirm_risky_attachments: bool,
        policy: AnonymousOutboundPolicy,
        undo_delay_secs: u64,
        protection: OutboundProtectionMode,
    ) -> Result<OutboundQueueRecord, String> {
        for att in attachments {
            match evaluate_forward_policy(att.scan_state) {
                ForwardAttachmentDecision::BlockedInfected { reason } => return Err(reason),
                ForwardAttachmentDecision::RequireConfirmation { reason, .. }
                    if !confirm_risky_attachments =>
                {
                    return Err(reason);
                }
                _ => {}
            }
        }

        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut outbound_atts = Vec::with_capacity(attachments.len());
        for att in attachments {
            let data = if !att.inline_bytes.is_empty() {
                att.inline_bytes.clone()
            } else if let Some(uuid) = att.source_blob_uuid.as_deref() {
                guard
                    .blobs
                    .get_blob(account_id, BlobKind::Attachment, uuid, None)?
            } else {
                Vec::new()
            };
            outbound_atts.push(OutboundAttachmentInput {
                filename: att.filename.clone(),
                mime_type: att.mime_type.clone(),
                data,
                keep_image_metadata: att.keep_image_metadata,
            });
        }

        let compiled_html = match body_mode {
            ComposeBodyMode::PlainText => None,
            ComposeBodyMode::Markdown => {
                Some(compile_restricted_markdown_to_email_html(body_text).html)
            }
        };

        let now_ms = now_epoch_ms();
        let idem = next_unique_id(&format!("compose-{account_id}"));
        let rec = match protection {
            OutboundProtectionMode::PgpMime => {
                let keys = guard.db.list_pgp_keys()?;
                let sender_rec = keys
                    .iter()
                    .find(|k| k.has_private_key && k.account_id == account_id)
                    .or_else(|| {
                        keys.iter()
                            .find(|k| k.has_private_key && k.email.eq_ignore_ascii_case(from_email))
                    })
                    .ok_or_else(|| {
                        "PGP/MIME requires an account private key. Generate one in Security Center -> Keys & Certs."
                            .to_owned()
                    })?;
                let primary_rcpt = to
                    .first()
                    .or_else(|| cc.first())
                    .ok_or_else(|| "PGP/MIME encryption requires at least one To or Cc recipient.".to_owned())?;
                let rcpt_rec = keys
                    .iter()
                    .find(|k| k.email.eq_ignore_ascii_case(primary_rcpt))
                    .ok_or_else(|| {
                        format!("No imported OpenPGP public key found for `{primary_rcpt}`.")
                    })?;
                let secret_bytes = guard
                    .db
                    .load_pgp_secret_bytes(&self.oauth_key, &sender_rec.fingerprint_hex)?
                    .ok_or_else(|| "Failed to load sealed OpenPGP private key.".to_owned())?;
                let sender_secret: PgpSecretKeyBundle = serde_json::from_slice(&secret_bytes)
                    .map_err(|e| format!("corrupt OpenPGP secret key bundle: {e}"))?;
                let pgp_atts: Vec<ProtectedAttachmentInput> = outbound_atts
                    .iter()
                    .map(|a| ProtectedAttachmentInput {
                        filename: a.filename.clone(),
                        mime_type: a.mime_type.clone(),
                        bytes: a.data.clone(),
                    })
                    .collect();
                let armored_eml = encrypt_and_sign_pgp_mime(
                    &sender_secret,
                    &rcpt_rec.public_key_armor,
                    &ProtectedEmailInput {
                        from: from_email.to_owned(),
                        to: primary_rcpt.clone(),
                        subject: subject.to_owned(),
                        date_rfc2822: if policy.utc_date {
                            "Thu, 17 Dec 2026 12:00:00 +0000".to_owned()
                        } else {
                            "Thu, 17 Dec 2026 07:00:00 -0500".to_owned()
                        },
                        body_plain: body_text.to_owned(),
                        body_html: compiled_html.clone(),
                        attachments: pgp_atts,
                    },
                )?;
                queue_prebuilt_outbound_message(
                    &guard.db,
                    &guard.blobs,
                    account_id,
                    from_email,
                    to,
                    cc,
                    bcc,
                    "Encrypted Message",
                    armored_eml.as_bytes(),
                    &idem,
                    undo_delay_secs,
                    now_ms,
                )?
            }
            OutboundProtectionMode::Smime => {
                let certs = guard.db.list_smime_certs()?;
                let sender_rec = certs
                    .iter()
                    .find(|c| c.has_private_key && c.account_id == account_id)
                    .or_else(|| {
                        certs
                            .iter()
                            .find(|c| c.has_private_key && c.email.eq_ignore_ascii_case(from_email))
                    })
                    .ok_or_else(|| {
                        "S/MIME requires an account certificate. Generate one in Security Center -> Keys & Certs."
                            .to_owned()
                    })?;
                let primary_rcpt = to
                    .first()
                    .or_else(|| cc.first())
                    .ok_or_else(|| "S/MIME encryption requires at least one To or Cc recipient.".to_owned())?;
                let rcpt_rec = certs
                    .iter()
                    .find(|c| c.email.eq_ignore_ascii_case(primary_rcpt))
                    .ok_or_else(|| {
                        format!("No imported S/MIME certificate found for `{primary_rcpt}`.")
                    })?;
                let secret_bytes = guard
                    .db
                    .load_smime_secret_bytes(&self.oauth_key, &sender_rec.fingerprint_sha256)?
                    .ok_or_else(|| "Failed to load sealed S/MIME private key.".to_owned())?;
                let sender_secret: SmimeSecretKeyBundle = serde_json::from_slice(&secret_bytes)
                    .map_err(|e| format!("corrupt S/MIME secret key bundle: {e}"))?;
                let smime_atts: Vec<ProtectedAttachmentInput> = outbound_atts
                    .iter()
                    .map(|a| ProtectedAttachmentInput {
                        filename: a.filename.clone(),
                        mime_type: a.mime_type.clone(),
                        bytes: a.data.clone(),
                    })
                    .collect();
                let smime_eml = sign_and_encrypt_smime(
                    &sender_secret,
                    &rcpt_rec.cert_pem,
                    &ProtectedEmailInput {
                        from: from_email.to_owned(),
                        to: primary_rcpt.clone(),
                        subject: subject.to_owned(),
                        date_rfc2822: if policy.utc_date {
                            "Thu, 17 Dec 2026 12:00:00 +0000".to_owned()
                        } else {
                            "Thu, 17 Dec 2026 07:00:00 -0500".to_owned()
                        },
                        body_plain: body_text.to_owned(),
                        body_html: compiled_html.clone(),
                        attachments: smime_atts,
                    },
                    now_ms,
                )?;
                queue_prebuilt_outbound_message(
                    &guard.db,
                    &guard.blobs,
                    account_id,
                    from_email,
                    to,
                    cc,
                    bcc,
                    "Encrypted Message",
                    smime_eml.as_bytes(),
                    &idem,
                    undo_delay_secs,
                    now_ms,
                )?
            }
            OutboundProtectionMode::None => {
                let mut all_rcpts: Vec<String> = Vec::with_capacity(to.len() + cc.len() + bcc.len());
                all_rcpts.extend(to.iter().cloned());
                all_rcpts.extend(cc.iter().cloned());
                all_rcpts.extend(bcc.iter().cloned());
                if let Some(req_domain) = self.policy.requires_e2ee_for_recipients(&all_rcpts) {
                    return Err(format!(
                        "Enterprise Policy requires PGP/MIME or S/MIME E2EE when sending to `{req_domain}`."
                    ));
                }
                let req = OutboundBuildRequest {
                    from_email,
                    to_emails: to,
                    cc_emails: cc,
                    bcc_emails: bcc,
                    subject,
                    body_plain: body_text,
                    body_html: compiled_html.as_deref(),
                    in_reply_to,
                    references,
                    now_epoch_secs: now_ms / 1000,
                    policy,
                    attachments: &outbound_atts,
                };
                queue_outbound_message(
                    &guard.db,
                    &guard.blobs,
                    &req,
                    account_id,
                    &idem,
                    undo_delay_secs,
                    now_ms,
                )?
            }
        };

        if let Some(did) = draft_id.filter(|s| !s.trim().is_empty()) {
            if let Some((acct_id, old_uuid)) = guard.db.delete_draft(did)? {
                let _ = guard
                    .blobs
                    .delete_blob(Some(&acct_id), BlobKind::Draft, &old_uuid);
            }
        }
        Ok(rec)
    }

    pub fn export_message_as_eml(
        &self,
        account_id: &str,
        raw_blob_uuid: Option<&str>,
        subject: &str,
        dest_dir: &Path,
    ) -> Result<PathBuf, String> {
        let raw = self.load_raw_eml(account_id, raw_blob_uuid)?;
        export_safe_eml(dest_dir, subject, &raw)
    }

    pub fn move_message_folder(
        &self,
        account_id: &str,
        message_id: &str,
        target_folder_id: &str,
    ) -> Result<Option<String>, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let resolved_target = Self::resolve_target_folder_id(&guard.db, account_id, target_folder_id);
        let src_msg = guard.db.get_message_by_id(message_id)?;
        let src_folder_remote = src_msg
            .as_ref()
            .and_then(|m| guard.db.get_folder(&m.folder_id).ok().flatten())
            .map(|f| f.remote_name);
        let src_uid = src_msg.as_ref().and_then(|m| m.uid);
        let dest_folder = guard.db.get_folder(&resolved_target)?;
        let dest_remote_name = dest_folder
            .as_ref()
            .map(|f| f.remote_name.clone())
            .unwrap_or_else(|| resolved_target.clone());
        let is_trash = dest_folder
            .as_ref()
            .is_some_and(|f| f.kind == FolderKind::Trash)
            || target_folder_id.eq_ignore_ascii_case("trash");

        let prev = guard
            .db
            .move_message_to_folder(message_id, &resolved_target)?;
        if prev.as_deref() != Some(resolved_target.as_str()) {
            let now_ms = now_epoch_ms();
            let kind = if is_trash {
                PendingActionKind::DeleteMessage
            } else {
                PendingActionKind::MoveFolder
            };
            let payload_json = serde_json::json!({
                "target_folder": resolved_target,
                "source_folder_id": prev,
                "source_remote_name": src_folder_remote,
                "source_uid": src_uid,
                "dest_remote_name": dest_remote_name,
            })
            .to_string();
            let _ = guard.db.enqueue_pending_action(&PendingAction {
                id: format!("pa-move-{message_id}-{now_ms}"),
                account_id: account_id.to_owned(),
                message_id: message_id.to_owned(),
                kind,
                payload_json,
                idempotency_key: format!("idem-move-{message_id}-{resolved_target}-{now_ms}"),
                attempts: 0,
                created_at_ms: now_ms,
            });
        }
        Ok(prev)
    }

    fn resolve_target_folder_id(
        db: &MailDatabase,
        account_id: &str,
        target_folder_id: &str,
    ) -> String {
        let role = match target_folder_id.trim().to_ascii_lowercase().as_str() {
            "inbox" => Some(FolderKind::Inbox),
            "archive" => Some(FolderKind::Archive),
            "trash" => Some(FolderKind::Trash),
            "spam" => Some(FolderKind::Spam),
            "sent" => Some(FolderKind::Sent),
            "drafts" => Some(FolderKind::Drafts),
            _ => None,
        };
        if let Some(kind) = role {
            if let Ok(Some(fid)) = db.resolve_account_folder_id_by_kind(account_id, kind) {
                return fid;
            }
        }
        target_folder_id.to_owned()
    }

    pub fn undo_move_message_folder(
        &self,
        message_id: &str,
        prev_folder_id: &str,
    ) -> Result<(), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.db.cancel_pending_move_actions(message_id);
        let _ = guard
            .db
            .move_message_to_folder(message_id, prev_folder_id)?;
        Ok(())
    }

    pub fn set_message_read_state(
        &self,
        account_id: &str,
        message_id: &str,
        unread: bool,
    ) -> Result<(), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.db.set_message_unread(message_id, unread)?;
        let now_ms = now_epoch_ms();
        let _ = guard.db.enqueue_pending_action(&PendingAction {
            id: format!("pa-unread-{message_id}-{now_ms}"),
            account_id: account_id.to_owned(),
            message_id: message_id.to_owned(),
            kind: if unread {
                PendingActionKind::MarkUnread
            } else {
                PendingActionKind::MarkRead
            },
            payload_json: format!("{{\"unread\":{unread}}}"),
            idempotency_key: format!("idem-unread-{message_id}-{unread}-{now_ms}"),
            attempts: 0,
            created_at_ms: now_ms,
        });
        Ok(())
    }

    pub fn toggle_message_tag(&self, message_id: &str, tag: &str) -> Result<Vec<String>, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .toggle_message_tag(message_id, tag)
    }

    pub fn index_stage1_body_for_fts(&self, message_id: &str, plain_text: &str) -> Result<(), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.db.update_message_body_fts(message_id, plain_text)?;
        let _ = guard.db.mark_reparsed(message_id, 2, now_epoch_ms());
        Ok(())
    }

    pub fn next_precache_candidates(
        &self,
        target_version: u32,
        limit: usize,
    ) -> Result<Vec<MessageRecord>, String> {
        let msgs = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .search_messages(None, None, "", 200)?;
        Ok(msgs
            .into_iter()
            .filter(|m| m.reparse_version < target_version)
            .take(limit)
            .collect())
    }

    pub fn list_known_contact_domains(
        &self,
        account_id: &str,
    ) -> Result<std::collections::HashSet<String>, String> {
        self.with_readonly_db(|db| db.list_known_contact_domains(account_id))
    }

    /// Reads cached sender domains strictly from `account_sender_domains` (O(D), zero table scan).
    pub fn list_known_contact_domains_fast(
        &self,
        account_id: &str,
    ) -> Result<std::collections::HashSet<String>, String> {
        self.with_readonly_db(|db| db.list_known_contact_domains_cached(account_id))
    }

    /// Performs the one-time non-blocking backfill of `account_sender_domains` on a read-only
    /// connection, acquiring the write lock only briefly to commit distinct `(account_id, domain)` rows.
    /// Returns `Ok(true)` if backfill ran, or `Ok(false)` if already ready.
    pub fn ensure_sender_domains_backfilled(&self) -> Result<bool, String> {
        let already_ready =
            self.with_readonly_db(|db| db.has_app_flag("sender_domains_v1_ready"))?;
        if already_ready {
            return Ok(false);
        }
        let pairs = self.with_readonly_db(|db| db.scan_all_sender_domains())?;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .apply_backfilled_sender_domains(&pairs)?;
        Ok(true)
    }

    pub fn flush_pending_notifications(&self, privacy_mode: bool) -> Result<usize, String> {
        self.flush_pending_notifications_with_options(
            mail_core::domain::UiLanguage::En,
            privacy_mode,
            true,
            true,
            true,
        )
    }

    pub fn flush_pending_notifications_with_options(
        &self,
        lang: mail_core::domain::UiLanguage,
        privacy_mode: bool,
        enable_popup: bool,
        enable_sound: bool,
        fullscreen_sound_only: bool,
    ) -> Result<usize, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pending = guard.db.list_pending_notifications()?;
        let count = pending.len();
        if count == 0 {
            return Ok(0);
        }
        let first_msg = if count == 1 && !privacy_mode {
            guard.db.get_message_by_id(&pending[0].message_id).ok().flatten()
        } else {
            None
        };
        for n in &pending {
            let _ = guard.db.mark_notification_dispatched(&n.id);
        }
        drop(guard);

        let mut payload = if count == 1 {
            let (sender, subject) = match first_msg {
                Some(msg) => {
                    let s = if msg.sender_name.trim().is_empty() {
                        msg.sender_address
                    } else {
                        msg.sender_name
                    };
                    (s, msg.subject)
                }
                None => (String::new(), String::new()),
            };
            mail_platform::format_notification_content_localized(
                lang,
                privacy_mode,
                &sender,
                &subject,
            )
        } else {
            let body = if lang.is_zh() {
                format!("收到 {count} 封新邮件")
            } else {
                format!("{count} new emails received")
            };
            mail_platform::PrivacyNotificationPayload {
                title: "Tmail".to_owned(),
                body,
                message_id: None,
            }
        };
        if count == 1 {
            payload.message_id = Some(pending[0].message_id.clone());
        }

        let suppress_popup = fullscreen_sound_only && mail_platform::is_other_app_fullscreen();
        if enable_popup && !suppress_popup {
            let _ = dispatch_desktop_notification(&payload);
        }
        if enable_sound {
            let _ = mail_platform::play_notification_sound();
        }
        Ok(count)
    }

    pub fn get_account_identity(&self, account_id: &str) -> Result<AccountIdentityRecord, String> {
        Ok(self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .get_account_identity(account_id)?
            .unwrap_or_else(|| AccountIdentityRecord::default_for(account_id)))
    }

    pub fn list_account_identities(&self) -> Result<Vec<AccountIdentityRecord>, String> {
        self.with_readonly_db(|db| db.list_account_identities())
    }

    pub fn save_account_identity(
        &self,
        account_id: &str,
        raw_aliases_csv: &str,
        signature_text: &str,
        signature_enabled: bool,
    ) -> Result<AccountIdentityRecord, String> {
        let aliases = parse_and_validate_aliases(raw_aliases_csv)?;
        let aliases_json = serde_json::to_string(&aliases)
            .map_err(|e| format!("serialize aliases failed: {e}"))?;
        let rec = AccountIdentityRecord {
            account_id: account_id.to_owned(),
            aliases_json,
            signature_text: signature_text.trim().to_owned(),
            signature_enabled,
            updated_at_ms: now_epoch_ms(),
        };
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .upsert_account_identity(&rec)?;
        Ok(rec)
    }

    pub fn list_mail_filter_rules(&self) -> Result<Vec<MailFilterRuleRecord>, String> {
        self.with_readonly_db(|db| db.list_mail_filter_rules())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_mail_filter_rule(
        &self,
        account_id: Option<String>,
        name: &str,
        match_from: &str,
        match_subject: &str,
        require_attachment: bool,
        action_kind: MailFilterActionKind,
        action_value: &str,
    ) -> Result<MailFilterRuleRecord, String> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("Filter rule name cannot be empty".to_owned());
        }
        if match_from.trim().is_empty() && match_subject.trim().is_empty() && !require_attachment {
            return Err("Specify at least one condition (From, Subject, or Has Attachment)".to_owned());
        }
        if matches!(
            action_kind,
            MailFilterActionKind::AddTag | MailFilterActionKind::MoveToFolder
        ) && action_value.trim().is_empty()
        {
            return Err("Action target value (tag or folder) cannot be empty".to_owned());
        }
        let now_ms = now_epoch_ms();
        let rec = MailFilterRuleRecord {
            id: format!("flt-{now_ms}-{}", clean_name.len()),
            account_id,
            name: clean_name.to_owned(),
            enabled: true,
            match_from: match_from.trim().to_owned(),
            match_subject: match_subject.trim().to_owned(),
            require_attachment,
            action_kind,
            action_value: action_value.trim().to_owned(),
            created_at_ms: now_ms,
        };
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .insert_mail_filter_rule(&rec)?;
        Ok(rec)
    }

    pub fn toggle_mail_filter_rule(&self, rule_id: &str, enabled: bool) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .set_mail_filter_rule_enabled(rule_id, enabled)
    }

    pub fn delete_mail_filter_rule(&self, rule_id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_mail_filter_rule(rule_id)
    }

    /// Runs all enabled local mail filter rules against cached messages in `folder_id`.
    /// Zero network egress; modifies SQLCipher state only.
    pub fn apply_mail_filter_rules_to_folder(
        &self,
        account_id: Option<&str>,
        folder_id: &str,
    ) -> Result<usize, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        apply_filter_rules_with_db(&guard.db, account_id, folder_id)
    }

    pub fn reclaim_idle_memory_now(&self) -> Result<bool, String> {
        let _ = self.incremental_vacuum_blobs(64);
        self.shrink_db_memory()?;
        Ok(reclaim_idle_heap())
    }

    pub fn blob_storage_stats(&self) -> BlobStorageStats {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.blobs.storage_stats()
    }

    pub fn incremental_vacuum_blobs(&self, pages_per_db: u32) -> Result<usize, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.blobs.incremental_vacuum_all(pages_per_db)
    }

    /// Runs one main-DB-driven legacy flat `.bin` migration batch (up to `max_batch`).
    /// When no live legacy files remain, removes truly orphaned flat `.bin` files.
    pub fn migrate_legacy_blobs_step(
        &self,
        max_batch: usize,
    ) -> Result<LegacyMigrationBatchReport, String> {
        let (refs, blobs) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let refs = guard.db.list_all_live_blob_refs()?;
            (
                refs,
                EncryptedBlobStore::new_tiered(
                    &self.blobs_dir,
                    SecretKey::from_bytes(*self.blob_key.as_bytes()),
                    SecretKey::from_bytes(*self.blob_db_key.as_bytes()),
                )?,
            )
        };
        let mut report = blobs.migrate_legacy_refs_batch(&refs, max_batch)?;
        if report.processed < max_batch && report.remaining_legacy_files > 0 {
            let live_uuids: std::collections::HashSet<String> =
                refs.iter().map(|r| r.uuid.clone()).collect();
            report.orphans_removed = blobs.cleanup_orphan_legacy_files(&live_uuids)?;
            report.remaining_legacy_files = blobs.storage_stats().legacy_flat_file_count;
        }
        Ok(report)
    }

    /// Scans all account small-blob databases for unreferenced orphan rows, deletes them,
    /// cleans orphan legacy flat `.bin` files, and runs `incremental_vacuum` on each DB.
    pub fn gc_and_vacuum_all_blobs(&self, vacuum_pages: u32) -> Result<BlobGcStats, String> {
        let (refs, accounts, blobs) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let refs = guard.db.list_all_live_blob_refs()?;
            let accounts = guard.db.list_accounts()?;
            (
                refs,
                accounts,
                EncryptedBlobStore::new_tiered(
                    &self.blobs_dir,
                    SecretKey::from_bytes(*self.blob_key.as_bytes()),
                    SecretKey::from_bytes(*self.blob_db_key.as_bytes()),
                )?,
            )
        };
        let mut total = BlobGcStats::default();
        let mut by_acct: std::collections::HashMap<String, std::collections::HashSet<(u8, String)>> =
            std::collections::HashMap::new();
        let mut all_live_uuids = std::collections::HashSet::new();
        for r in refs {
            all_live_uuids.insert(r.uuid.clone());
            by_acct
                .entry(r.account_id)
                .or_default()
                .insert((r.kind_tag, r.uuid));
        }
        for acct in accounts {
            let live_set = by_acct.remove(&acct.id).unwrap_or_default();
            let stats = blobs.gc_and_vacuum_account(&acct.id, &live_set, vacuum_pages)?;
            total.orphan_rows_deleted += stats.orphan_rows_deleted;
            total.bytes_before = total.bytes_before.saturating_add(stats.bytes_before);
            total.bytes_after = total.bytes_after.saturating_add(stats.bytes_after);
        }
        let orphan_files = blobs.cleanup_orphan_legacy_files(&all_live_uuids)?;
        total.orphan_rows_deleted += orphan_files;
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(live_ids) = guard.db.list_all_message_ids() {
                if let Ok((swept, _)) = guard.remote_cache.reconcile_live_messages(&live_ids) {
                    total.orphan_rows_deleted += swept;
                }
            }
        }
        Ok(total)
    }
}

/// Outbound attachment input passed from the Composer into `LocalMailVault::send_composed_email`.
#[derive(Debug, Clone)]
pub struct ComposeAttachmentInput {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub source_blob_uuid: Option<String>,
    pub inline_bytes: Vec<u8>,
    pub keep_image_metadata: bool,
    pub scan_state: ScanState,
}

fn apply_filter_rules_with_db(
    db: &mail_storage::db::MailDatabase,
    account_id: Option<&str>,
    folder_id: &str,
) -> Result<usize, String> {
    let rules = db.list_mail_filter_rules()?;
    if !rules.iter().any(|r| r.enabled) {
        return Ok(0);
    }
    let messages = db.list_messages(account_id, Some(folder_id), 500)?;
    let folders = db.list_folders(None)?;
    let mut touched = 0usize;
    for msg in messages {
        let mut msg_touched = false;
        for rule in &rules {
            if !mail_filter_rule_matches(rule, &msg) {
                continue;
            }
            match rule.action_kind {
                MailFilterActionKind::MarkRead => {
                    if msg.unread {
                        let _ = db.set_message_unread(&msg.id, false);
                        msg_touched = true;
                    }
                }
                MailFilterActionKind::Star => {
                    if !msg.starred {
                        let _ = db.apply_local_flag_mutation(&msg.id, None, Some(true), None);
                        msg_touched = true;
                    }
                }
                MailFilterActionKind::AddTag => {
                    let tag = rule.action_value.trim();
                    if !tag.is_empty() {
                        let existing = mail_core::presentation::parse_message_tags_json(&msg.tags_json);
                        if !existing.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
                            let _ = db.toggle_message_tag(&msg.id, tag);
                            msg_touched = true;
                        }
                    }
                }
                MailFilterActionKind::Archive => {
                    let target = folders
                        .iter()
                        .find(|f| f.account_id == msg.account_id && f.kind == FolderKind::Archive)
                        .map(|f| f.id.as_str())
                        .unwrap_or("archive");
                    if msg.folder_id != target {
                        let _ = db.move_message_to_folder(&msg.id, target);
                        msg_touched = true;
                    }
                }
                MailFilterActionKind::MoveToFolder => {
                    let raw = rule.action_value.trim();
                    let target_id = folders
                        .iter()
                        .find(|f| {
                            (f.id == raw || f.label.eq_ignore_ascii_case(raw))
                                && (f.account_id == msg.account_id || f.account_id.is_empty())
                        })
                        .map(|f| f.id.as_str());
                    if let Some(tid) = target_id {
                        if msg.folder_id != tid {
                            let _ = db.move_message_to_folder(&msg.id, tid);
                            msg_touched = true;
                        }
                    }
                }
            }
        }
        if msg_touched {
            touched += 1;
        }
    }
    Ok(touched)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1_765_872_000_000)
}

fn posture_from_status(status: &VaultMetaStatus) -> VaultPosture {
    if status.mode == mail_storage::KeyringMode::MasterPasswordArgon2id {
        if status.user_configured {
            VaultPosture {
                mode_label: "Vault: Argon2id (Locked PW)".to_owned(),
                detail: "User Master Password (Argon2id + Envelope AEAD · OS keyring purged)"
                    .to_owned(),
                user_master_password: true,
                os_keyring_available: status.os_keyring_available,
            }
        } else {
            VaultPosture {
                mode_label: "Vault: Argon2id".to_owned(),
                detail: "Master-password Argon2id + SQLCipher 4 active (OS keyring excluded)"
                    .to_owned(),
                user_master_password: false,
                os_keyring_available: status.os_keyring_available,
            }
        }
    } else {
        let label = if cfg!(target_os = "windows") {
            "Vault: DPAPI"
        } else {
            "Vault: Secret Service"
        };
        VaultPosture {
            mode_label: label.to_owned(),
            detail: "OS keyring + HKDF subkeys + SQLCipher 4 active".to_owned(),
            user_master_password: false,
            os_keyring_available: status.os_keyring_available,
        }
    }
}

fn unlock_keys<B: OsKeyringBackend>(
    vault: &KeyVault<B>,
    data_dir: &Path,
    master_password_fallback: Option<&str>,
) -> Result<(DerivedKeyBundle, VaultPosture), String> {
    if vault.backend().is_available()
        && !matches!(
            vault.active_mode(data_dir)?,
            mail_storage::KeyringMode::MasterPasswordArgon2id
        )
    {
        let keys = vault.unlock_or_init_os_keyring(data_dir)?;
        let status = vault.inspect_status(data_dir)?;
        return Ok((keys, posture_from_status(&status)));
    }

    let status_before = vault.inspect_status(data_dir)?;
    if status_before.user_configured && master_password_fallback.is_none() {
        return Err("Vault requires user master password".to_owned());
    }
    let password = master_password_fallback.unwrap_or("tmail-local-dev-argon2id-session");
    let meta_exists = data_dir.join("vault_meta.json").exists();
    let keys = if meta_exists {
        vault.unlock_with_master_password(data_dir, password)?
    } else {
        // Keep Argon2 parameters practical for interactive dev/smoke boot while testing real KDF.
        vault.enable_master_password(
            data_dir,
            password,
            Argon2Params {
                m_cost_kib: 16_384,
                t_cost: 2,
                p_cost: 1,
            },
        )?
    };
    let _ = matches!(
        vault.backend().load_secret("tmail.vault.v1", "master-key"),
        KeyringLoad::NotFound | KeyringLoad::Unavailable(_)
    );
    let status = vault.inspect_status(data_dir)?;
    Ok((keys, posture_from_status(&status)))
}

fn seed_initial_mailbox(db: &MailDatabase, blobs: &EncryptedBlobStore) -> Result<(), String> {
    for (idx, acct) in seed_accounts().into_iter().enumerate() {
        db.upsert_account(&AccountRecord {
            id: acct.id.clone(),
            label: acct.label,
            email: acct.address,
            provider_id: if idx == 0 {
                "gmail".to_owned()
            } else {
                "fastmail".to_owned()
            },
            color_index: acct.color_index as u16,
            sent_policy_override: None,
            sync_state: acct.sync_state,
            created_at_ms: 1_700_000_000_000 + idx as i64,
        })?;
    }

    let folders = seed_folders();
    for (idx, f) in folders.into_iter().enumerate() {
        let acct_id = if idx % 2 == 0 { "work" } else { "personal" };
        db.upsert_folder(&FolderRecord {
            id: f.id.clone(),
            account_id: acct_id.to_owned(),
            remote_name: match f.kind {
                FolderKind::Inbox => "INBOX".to_owned(),
                _ => f.label.clone(),
            },
            label: f.label,
            kind: f.kind,
            uid_validity: 100 + idx as u32,
            uid_next: 50,
            highest_modseq: 1,
            unread_count: f.unread_count,
            total_count: f.total_count,
        })?;
    }

    for (idx, seed) in seed_messages().into_iter().enumerate() {
        persist_seed_message(db, blobs, idx, &seed)?;
    }
    Ok(())
}

fn persist_seed_message(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    idx: usize,
    seed: &SeedMessage,
) -> Result<(), String> {
    let raw_receipt = blobs.put_blob(&seed.row.account_id, BlobKind::RawMessage, &seed.raw_eml)?;
    let body_text = String::from_utf8_lossy(&seed.raw_eml).into_owned();
    let plan = MimePlanV1 {
        version: 1,
        has_html: body_text.contains("<html"),
        has_plain: true,
        parts: seed
            .attachments
            .iter()
            .map(|a| MimePartSummary {
                part_id: a.part_id.clone(),
                content_type: a.mime_type.clone(),
                filename: Some(a.filename.clone()),
                size_bytes: a.size_bytes,
                is_attachment: true,
            })
            .collect(),
    };
    let plan_json = serde_json::to_string(&plan).map_err(|e| format!("encode mime plan: {e}"))?;
    let tags_json = serde_json::to_string(&seed.tags).map_err(|e| format!("encode tags: {e}"))?;

    let msg = MessageRecord {
        id: seed.row.id.clone(),
        account_id: seed.row.account_id.clone(),
        folder_id: seed.folder_id.to_owned(),
        uid: Some((1000 + idx) as u32),
        gm_msgid: None,
        gm_thrid: None,
        message_id: Some(format!("<{}@tmail.invalid>", seed.row.id)),
        in_reply_to: None,
        references_header: None,
        thread_id: format!("thread-{}", seed.row.id),
        subject: seed.row.subject.clone(),
        sender_name: seed.row.sender_name.clone(),
        sender_address: seed.row.sender_address.clone(),
        recipients_json: "[\"sec-ops@corp.invalid\"]".to_owned(),
        date_epoch_ms: 1_700_000_100_000 - (idx as i64) * 3_600_000,
        time_label: seed.row.time_label.clone(),
        date_group: seed.row.date_group.clone(),
        preview: seed.row.preview.clone(),
        tags_json,
        spf_pass: seed.spf_pass,
        dkim_pass: seed.dkim_pass,
        dmarc_pass: seed.dmarc_pass,
        unread: seed.row.unread,
        starred: seed.folder_id == "starred",
        has_attachments: seed.row.has_attachments,
        phishing_warning: seed.row.phishing_warning,
        scan_state: seed.row.scan_state,
        mime_plan_version: 1,
        mime_plan_json: Some(plan_json),
        raw_blob_uuid: Some(raw_receipt.uuid),
        reparse_version: 1,
    };
    db.upsert_message(&msg, &body_text)?;

    let mut att_records = Vec::with_capacity(seed.attachments.len());
    for att in &seed.attachments {
        let quarantined = att.scan_state == mail_core::ScanState::Infected;
        let kind = if quarantined {
            BlobKind::Quarantine
        } else {
            BlobKind::Attachment
        };
        let blob = blobs.put_blob(
            &seed.row.account_id,
            kind,
            format!("phase1-fixture-attachment:{}", att.filename).as_bytes(),
        )?;
        att_records.push(AttachmentRecord {
            id: format!("{}-{}", seed.row.id, att.part_id),
            message_id: seed.row.id.clone(),
            part_id: att.part_id.clone(),
            filename: att.filename.clone(),
            mime_type: att.mime_type.clone(),
            size_bytes: att.size_bytes,
            has_bidi_override: att.has_bidi_override,
            scan_state: att.scan_state,
            blob_uuid: Some(blob.uuid),
            sha256_hex: Some(blob.sha256_hex),
            quarantined,
            scan_engine: att.scan_engine.clone(),
            scan_signature_version: None,
            scan_threat_name: quarantined.then(|| "Trojan:Win32/EicarSample.A".to_owned()),
            scan_detail: att.scan_detail.clone(),
            scanned_at_ms: None,
        });
    }
    if !att_records.is_empty() {
        db.upsert_attachments(&att_records)?;
    }
    Ok(())
}

fn resolve_data_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("TMAIL_DATA_DIR") {
        return PathBuf::from(explicit);
    }
    let boot = mail_platform::bootstrap::load_bootstrap_config();
    if let Some(custom) = boot
        .custom_data_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return PathBuf::from(custom);
    }
    if let Ok(cwd) = std::env::current_dir() {
        let local_cache = cwd.join(".cache");
        if local_cache.is_dir() {
            return local_cache.join("tmail-data");
        }
    }
    let persistent_dir = persistent_os_data_dir();
    let legacy_temp = std::env::temp_dir().join("tmail-phase1-data");
    migrate_legacy_data_dir_if_needed(&legacy_temp, &persistent_dir);
    persistent_dir
}

fn persistent_os_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("Tmail").join("data");
        }
        if let Some(roaming) = std::env::var_os("APPDATA") {
            return PathBuf::from(roaming).join("Tmail").join("data");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("tmail");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".local").join("share").join("tmail");
        }
    }
    std::env::temp_dir().join("tmail-phase1-data")
}

fn migrate_legacy_data_dir_if_needed(legacy_dir: &Path, new_dir: &Path) {
    if legacy_dir == new_dir || !legacy_dir.is_dir() {
        return;
    }
    if new_dir.join("vault_meta.json").is_file() || new_dir.join("tmail.db").is_file() {
        return;
    }
    // Never resurrect a legacy temp vault if it was already migrated once, or if the user
    // wiped `%LOCALAPPDATA%\Tmail\keyring` (which permanently deleted the DPAPI key that
    // encrypted the legacy `tmail.db`, guaranteeing `file is not a database` on reopen).
    if legacy_dir.join(".tmail-migrated").is_file() {
        return;
    }
    let legacy_has_vault = legacy_dir.join("vault_meta.json").is_file()
        || legacy_dir.join("tmail.db").is_file()
        || legacy_dir.join("tmail_vault.db").is_file();
    if !legacy_has_vault {
        return;
    }
    let legacy_is_master_pw = std::fs::read_to_string(legacy_dir.join("vault_meta.json"))
        .ok()
        .is_some_and(|s| s.contains("\"user_configured\": true") || s.contains("\"user_configured\":true"));
    if !legacy_is_master_pw {
        let kr = PlatformKeyring;
        let has_key = matches!(
            kr.load_secret(
                mail_storage::crypto::KEYRING_SERVICE,
                mail_storage::crypto::KEYRING_ACCOUNT
            ),
            KeyringLoad::Found(_)
        );
        if !has_key {
            return;
        }
    }
    if copy_dir_recursive_non_destructive(legacy_dir, new_dir).is_ok() {
        let _ = std::fs::write(legacy_dir.join(".tmail-migrated"), b"migrated\n");
    }
}

fn copy_dir_recursive_non_destructive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive_non_destructive(&entry.path(), &dst_path)?;
        } else if ty.is_file() && !dst_path.exists() {
            let _ = std::fs::copy(entry.path(), dst_path);
        }
    }
    Ok(())
}

fn is_placeholder_attachment_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("attachment.bin") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(mid) = lower.strip_prefix("part-").and_then(|s| s.strip_suffix(".bin")) {
        return !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    }
    false
}

fn part_id_sort_key(part_id: &str) -> (u8, Vec<u64>, &str) {
    let mut nums = Vec::new();
    let numeric = !part_id.is_empty()
        && part_id.split('.').all(|seg| {
            if let Ok(n) = seg.parse::<u64>() {
                nums.push(n);
                true
            } else {
                false
            }
        });
    if numeric {
        (0, nums, part_id)
    } else {
        (1, Vec::new(), part_id)
    }
}

fn wire_or_decoded_size_diff(rec_size: u64, decoded_len: u64) -> u64 {
    let base64_est = decoded_len.div_ceil(3).saturating_mul(4);
    rec_size
        .abs_diff(decoded_len)
        .min(rec_size.abs_diff(base64_est))
}

fn assign_best_match<F>(
    existing_atts: &[AttachmentRecord],
    extracted: &[crate::worker_client::ExtractedAttachmentBlob],
    used_rec: &mut [bool],
    matched: &mut [Option<usize>],
    predicate: F,
) where
    F: Fn(&AttachmentRecord, &crate::worker_client::ExtractedAttachmentBlob) -> bool,
{
    for (item_idx, item) in extracted.iter().enumerate() {
        if matched[item_idx].is_some() || item.truncated_or_skipped || item.bytes.is_empty() {
            continue;
        }
        let decoded_len = item.bytes.len() as u64;
        let best = existing_atts
            .iter()
            .enumerate()
            .filter(|(rec_idx, rec)| !used_rec[*rec_idx] && predicate(rec, item))
            .min_by_key(|(_, rec)| wire_or_decoded_size_diff(rec.size_bytes, decoded_len))
            .map(|(rec_idx, _)| rec_idx);
        if let Some(rec_idx) = best {
            used_rec[rec_idx] = true;
            matched[item_idx] = Some(rec_idx);
        }
    }
}

/// Maps sandbox-extracted attachment blobs (`att-0`, `att-1`, ...) back to persisted
/// `attachments` rows, bridging IMAP `BODYSTRUCTURE` part IDs (`1.2`, `1.3`, ...) to
/// `mail-parser` traversal indices without double-assigning or mis-binding already
/// materialized records.
fn match_extracted_attachments_to_records(
    msg_id: &str,
    existing_atts: &[AttachmentRecord],
    extracted: &[crate::worker_client::ExtractedAttachmentBlob],
) -> Vec<Option<usize>> {
    let mut used_rec = vec![false; existing_atts.len()];
    let mut matched = vec![None; extracted.len()];

    // Tier 1: exact DB id or part_id (`stage1` / PGP / fixtures).
    assign_best_match(
        existing_atts,
        extracted,
        &mut used_rec,
        &mut matched,
        |rec, item| {
            rec.part_id == item.part_id || rec.id == format!("{msg_id}-{}", item.part_id)
        },
    );

    // Tier 2: exact non-placeholder filename + MIME type.
    assign_best_match(
        existing_atts,
        extracted,
        &mut used_rec,
        &mut matched,
        |rec, item| {
            !is_placeholder_attachment_name(&rec.filename)
                && !is_placeholder_attachment_name(&item.filename)
                && rec.filename.trim().eq_ignore_ascii_case(item.filename.trim())
                && rec.mime_type.trim().eq_ignore_ascii_case(item.mime_type.trim())
        },
    );

    // Tier 3: exact non-placeholder filename (handles MIME differences like octet-stream).
    assign_best_match(
        existing_atts,
        extracted,
        &mut used_rec,
        &mut matched,
        |rec, item| {
            !is_placeholder_attachment_name(&rec.filename)
                && !is_placeholder_attachment_name(&item.filename)
                && rec.filename.trim().eq_ignore_ascii_case(item.filename.trim())
        },
    );

    // Tier 4: exact MIME type when either side uses a placeholder fallback name.
    assign_best_match(
        existing_atts,
        extracted,
        &mut used_rec,
        &mut matched,
        |rec, item| {
            (is_placeholder_attachment_name(&rec.filename)
                || is_placeholder_attachment_name(&item.filename))
                && rec.mime_type.trim().eq_ignore_ascii_case(item.mime_type.trim())
        },
    );

    // Tier 5: 1-to-1 numeric MIME-order fallback when counts agree and metadata is compatible.
    let unmatched_items: Vec<usize> = extracted
        .iter()
        .enumerate()
        .filter_map(|(idx, item)| {
            (matched[idx].is_none() && !item.truncated_or_skipped && !item.bytes.is_empty())
                .then_some(idx)
        })
        .collect();
    let mut unmatched_recs: Vec<usize> = used_rec
        .iter()
        .enumerate()
        .filter_map(|(idx, used)| (!*used).then_some(idx))
        .collect();
    if !unmatched_items.is_empty() && unmatched_items.len() == unmatched_recs.len() {
        unmatched_recs.sort_by(|&a, &b| {
            part_id_sort_key(&existing_atts[a].part_id)
                .cmp(&part_id_sort_key(&existing_atts[b].part_id))
        });
        let compatible = unmatched_items
            .iter()
            .zip(&unmatched_recs)
            .all(|(&item_idx, &rec_idx)| {
                let rec = &existing_atts[rec_idx];
                let item = &extracted[item_idx];
                is_placeholder_attachment_name(&rec.filename)
                    || is_placeholder_attachment_name(&item.filename)
                    || rec.mime_type.trim().eq_ignore_ascii_case(item.mime_type.trim())
                    || rec
                        .mime_type
                        .trim()
                        .eq_ignore_ascii_case("application/octet-stream")
                    || item
                        .mime_type
                        .trim()
                        .eq_ignore_ascii_case("application/octet-stream")
            });
        if compatible {
            for (item_idx, rec_idx) in unmatched_items.into_iter().zip(unmatched_recs) {
                used_rec[rec_idx] = true;
                matched[item_idx] = Some(rec_idx);
            }
        }
    }

    matched
}

impl LocalMailVault {
    // --- V2.7-A Contacts, Calendar & Tasks (local SQLCipher, zero network egress) ---

    pub fn list_contacts(
        &self,
        query: &str,
        starred_only: bool,
    ) -> Result<Vec<ContactRecord>, String> {
        self.with_readonly_db(|db| db.list_contacts(query, starred_only))
    }

    pub fn list_contact_emails(&self) -> Result<std::collections::HashSet<String>, String> {
        self.with_readonly_db(|db| db.list_contact_emails())
    }

    pub fn save_contact(&self, mut contact: ContactRecord) -> Result<ContactRecord, String> {
        let now = now_epoch_ms();
        if contact.id.trim().is_empty() {
            contact.id = next_unique_id("cnt");
            contact.created_at_ms = now;
        }
        contact.display_name = contact.display_name.trim().to_owned();
        contact.email = contact.email.trim().to_owned();
        if contact.display_name.is_empty() && contact.email.is_empty() {
            return Err("Contact requires a display name or email address".to_owned());
        }
        if contact.display_name.is_empty() {
            contact.display_name = contact.email.clone();
        }
        contact.updated_at_ms = now;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .upsert_contact(&contact)?;
        Ok(contact)
    }

    pub fn delete_contact(&self, id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_contact(id)
    }

    pub fn delete_contacts_batch(&self, ids: &[String]) -> Result<usize, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut deleted = 0usize;
        for id in ids {
            if guard.db.delete_contact(id)? {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    pub fn seed_contacts_from_senders(&self, limit: usize) -> Result<usize, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .import_contacts_from_messages(limit, now_epoch_ms())
    }

    pub fn add_contact_from_message(&self, message_id: &str) -> Result<ContactRecord, String> {
        let msg = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .get_message_by_id(message_id)?
            .ok_or_else(|| "Message not found".to_owned())?;
        let email = msg.sender_address.trim().to_owned();
        let existing = self.list_contacts(&email, false)?;
        if let Some(found) = existing
            .into_iter()
            .find(|c| c.email.eq_ignore_ascii_case(&email))
        {
            return Ok(found);
        }
        let now = now_epoch_ms();
        self.save_contact(ContactRecord {
            id: next_unique_id("cnt"),
            display_name: if msg.sender_name.trim().is_empty() {
                email.clone()
            } else {
                msg.sender_name
            },
            email,
            phone: String::new(),
            organization: String::new(),
            group_name: String::new(),
            notes: String::new(),
            local_avatar_path: None,
            starred: false,
            created_at_ms: now,
            updated_at_ms: now,
        })
    }

    pub fn import_vcf_bytes(&self, bytes: &[u8]) -> Result<usize, String> {
        if bytes.len() > mail_protocol::pim::MAX_PIM_FILE_BYTES {
            return Err("vCard file exceeds 4 MiB cap".to_owned());
        }
        let parsed = mail_protocol::pim::parse_vcf_contacts(bytes, now_epoch_ms())?;
        let existing = self.list_contact_emails()?;
        let mut seen = existing;
        let mut added = 0usize;
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for c in parsed {
            let key = c.email.trim().to_ascii_lowercase();
            if !key.is_empty() && !seen.insert(key) {
                continue;
            }
            guard.db.upsert_contact(&c)?;
            added += 1;
        }
        Ok(added)
    }

    pub fn import_vcf_from_path(&self, path: &Path) -> Result<usize, String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("stat vCard file `{}` failed: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("Refusing symlink or non-regular vCard file".to_owned());
        }
        if meta.len() as usize > mail_protocol::pim::MAX_PIM_FILE_BYTES {
            return Err("vCard file exceeds 4 MiB cap".to_owned());
        }
        let bytes = std::fs::read(path)
            .map_err(|e| format!("read vCard file `{}` failed: {e}", path.display()))?;
        self.import_vcf_bytes(&bytes)
    }

    pub fn import_vcf_attachment(&self, message_id: &str, part_id: &str) -> Result<usize, String> {
        let att_id = format!("{message_id}-{part_id}");
        let (_att, _acct, bytes) = self.ensure_attachment_blob_materialized(&att_id)?;
        self.import_vcf_bytes(&bytes)
    }

    pub fn export_contacts_vcf(&self) -> Result<String, String> {
        let contacts = self.list_contacts("", false)?;
        Ok(mail_protocol::pim::export_contacts_to_vcf(&contacts))
    }

    pub fn export_contacts_vcf_by_ids(
        &self,
        ids: &std::collections::HashSet<String>,
    ) -> Result<String, String> {
        let contacts: Vec<ContactRecord> = self
            .list_contacts("", false)?
            .into_iter()
            .filter(|c| ids.contains(&c.id))
            .collect();
        Ok(mail_protocol::pim::export_contacts_to_vcf(&contacts))
    }

    pub fn list_calendar_events_for_month(
        &self,
        year: i32,
        month: u32,
        tz_offset_secs: i64,
    ) -> Result<Vec<CalendarEventRecord>, String> {
        let (start_ms, end_ms) =
            mail_core::presentation::month_grid_epoch_range(year, month, tz_offset_secs);
        self.with_readonly_db(|db| db.list_calendar_events(start_ms, end_ms))
    }

    pub fn list_all_calendar_events(&self) -> Result<Vec<CalendarEventRecord>, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .list_all_calendar_events()
    }

    pub fn save_calendar_event(
        &self,
        mut ev: CalendarEventRecord,
    ) -> Result<CalendarEventRecord, String> {
        let now = now_epoch_ms();
        if ev.id.trim().is_empty() {
            ev.id = next_unique_id("ev");
            ev.created_at_ms = now;
        }
        ev.title = ev.title.trim().to_owned();
        if ev.title.is_empty() {
            return Err("Event title cannot be empty".to_owned());
        }
        if ev.end_epoch_ms < ev.start_epoch_ms {
            ev.end_epoch_ms = ev.start_epoch_ms.saturating_add(3_600_000);
        }
        ev.updated_at_ms = now;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .upsert_calendar_event(&ev)?;
        Ok(ev)
    }

    pub fn delete_calendar_event(&self, id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_calendar_event(id)
    }

    pub fn create_event_from_message(&self, message_id: &str) -> Result<CalendarEventRecord, String> {
        let msg = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .get_message_by_id(message_id)?
            .ok_or_else(|| "Message not found".to_owned())?;
        let now = now_epoch_ms();
        // Default to next full hour for 1 hour.
        let start = ((now / 3_600_000) + 1) * 3_600_000;
        self.save_calendar_event(CalendarEventRecord {
            id: next_unique_id("ev"),
            account_id: Some(msg.account_id),
            title: msg.subject,
            location: String::new(),
            description: format!("{} <{}>\n{}", msg.sender_name, msg.sender_address, msg.preview),
            start_epoch_ms: start,
            end_epoch_ms: start + 3_600_000,
            all_day: false,
            color_index: 0,
            recurrence: RecurrenceKind::None,
            reminder_minutes: Some(15),
            reminder_fired_at_ms: None,
            source_message_id: Some(msg.id),
            ics_uid: None,
            created_at_ms: now,
            updated_at_ms: now,
        })
    }

    pub fn import_ics_bytes(&self, bytes: &[u8], tz_offset_secs: i64) -> Result<usize, String> {
        if bytes.len() > mail_protocol::pim::MAX_PIM_FILE_BYTES {
            return Err("ICS file exceeds 4 MiB cap".to_owned());
        }
        let events = mail_protocol::pim::parse_ics_events(bytes, tz_offset_secs, now_epoch_ms())?;
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0usize;
        for mut ev in events {
            if let Some(uid) = ev.ics_uid.as_deref() {
                if let Some(existing_id) = guard.db.find_calendar_event_id_by_ics_uid(uid)? {
                    ev.id = existing_id;
                }
            }
            guard.db.upsert_calendar_event(&ev)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn import_ics_from_path(&self, path: &Path, tz_offset_secs: i64) -> Result<usize, String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("stat ICS file `{}` failed: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("Refusing symlink or non-regular ICS file".to_owned());
        }
        if meta.len() as usize > mail_protocol::pim::MAX_PIM_FILE_BYTES {
            return Err("ICS file exceeds 4 MiB cap".to_owned());
        }
        let bytes = std::fs::read(path)
            .map_err(|e| format!("read ICS file `{}` failed: {e}", path.display()))?;
        self.import_ics_bytes(&bytes, tz_offset_secs)
    }

    pub fn import_ics_attachment(
        &self,
        message_id: &str,
        part_id: &str,
        tz_offset_secs: i64,
    ) -> Result<usize, String> {
        let att_id = format!("{message_id}-{part_id}");
        let (_att, _acct, bytes) = self.ensure_attachment_blob_materialized(&att_id)?;
        self.import_ics_bytes(&bytes, tz_offset_secs)
    }

    pub fn export_calendar_ics(&self) -> Result<String, String> {
        let events = self.list_all_calendar_events()?;
        Ok(mail_protocol::pim::export_events_to_ics(&events))
    }

    pub fn list_tasks(
        &self,
        filter: TaskFilter,
        tz_offset_secs: i64,
    ) -> Result<Vec<TaskRecord>, String> {
        self.with_readonly_db(|db| db.list_tasks(filter, now_epoch_ms(), tz_offset_secs))
    }

    pub fn save_task(&self, mut task: TaskRecord) -> Result<TaskRecord, String> {
        let now = now_epoch_ms();
        if task.id.trim().is_empty() {
            task.id = next_unique_id("task");
            task.created_at_ms = now;
        }
        task.title = task.title.trim().to_owned();
        if task.title.is_empty() {
            return Err("Task title cannot be empty".to_owned());
        }
        task.updated_at_ms = now;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .upsert_task(&task)?;
        Ok(task)
    }

    pub fn toggle_task_done(&self, id: &str) -> Result<Option<TaskStatus>, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .toggle_task_done(id, now_epoch_ms())
    }

    pub fn delete_task(&self, id: &str) -> Result<bool, String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .delete_task(id)
    }

    pub fn create_task_from_message(&self, message_id: &str) -> Result<TaskRecord, String> {
        let msg = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .db
            .get_message_by_id(message_id)?
            .ok_or_else(|| "Message not found".to_owned())?;
        let now = now_epoch_ms();
        self.save_task(TaskRecord {
            id: next_unique_id("task"),
            account_id: Some(msg.account_id),
            title: msg.subject,
            notes: format!("From: {} <{}>\n{}", msg.sender_name, msg.sender_address, msg.preview),
            status: TaskStatus::Todo,
            priority: TaskPriority::Medium,
            due_epoch_ms: None,
            reminder_epoch_ms: None,
            reminder_fired_at_ms: None,
            tags_json: "[]".to_owned(),
            source_message_id: Some(msg.id),
            created_at_ms: now,
            updated_at_ms: now,
        })
    }

    /// Dispatches local due calendar & task reminders honoring existing notification & privacy settings.
    pub fn flush_due_pim_reminders(&self, now_ms: i64) -> Result<usize, String> {
        let settings = self.load_settings();
        let (due_events, due_tasks) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.db.list_due_calendar_reminders(now_ms)?,
                guard.db.list_due_task_reminders(now_ms)?,
            )
        };
        if due_events.is_empty() && due_tasks.is_empty() {
            return Ok(0);
        }
        let suppress_popup =
            settings.notification_fullscreen_sound_only && mail_platform::is_other_app_fullscreen();
        let mut fired = 0usize;
        for ev in due_events {
            let title = mail_core::presentation::tr(
                settings.language,
                "Tmail Calendar Reminder",
                "Tmail 日历提醒",
            );
            let body = if settings.privacy_notifications {
                mail_core::presentation::tr(
                    settings.language,
                    "Upcoming scheduled event",
                    "有一项日程即将开始",
                )
                .to_owned()
            } else {
                ev.title.clone()
            };
            if settings.notification_popup && !suppress_popup {
                let payload = mail_platform::PrivacyNotificationPayload {
                    title: title.to_owned(),
                    body,
                    message_id: None,
                };
                let _ = dispatch_desktop_notification(&payload);
            }
            if settings.notification_sound {
                let _ = mail_platform::play_notification_sound();
            }
            self.inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .db
                .mark_calendar_reminder_fired(&ev.id, now_ms)?;
            fired += 1;
        }
        for t in due_tasks {
            let title = mail_core::presentation::tr(
                settings.language,
                "Tmail Task Reminder",
                "Tmail 任务提醒",
            );
            let body = if settings.privacy_notifications {
                mail_core::presentation::tr(
                    settings.language,
                    "Task reminder due",
                    "有一项待办任务已到期",
                )
                .to_owned()
            } else {
                t.title.clone()
            };
            if settings.notification_popup && !suppress_popup {
                let payload = mail_platform::PrivacyNotificationPayload {
                    title: title.to_owned(),
                    body,
                    message_id: None,
                };
                let _ = dispatch_desktop_notification(&payload);
            }
            if settings.notification_sound {
                let _ = mail_platform::play_notification_sound();
            }
            self.inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .db
                .mark_task_reminder_fired(&t.id, now_ms)?;
            fired += 1;
        }
        Ok(fired)
    }

    // ========================================================================
    // V2.9.0: End-to-End Encrypted Backup, Data Directory, Logging, Cache & Reset
    // ========================================================================

    /// Returns the active vault data directory path.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the platform default data directory (ignoring any custom override).
    pub fn default_os_data_dir() -> PathBuf {
        persistent_os_data_dir()
    }

    /// Saves one AEAD-encrypted backup secret slot (`passphrase`, `s3_secret_key`, `webdav_password`)
    /// into `app_secrets` and updates the corresponding `has_*` boolean flag in settings.
    pub fn save_backup_secret(&self, slot: &str, value: &str) -> Result<(), String> {
        let secret_key = match slot {
            "passphrase" => "backup_passphrase",
            "s3_secret_key" => "backup_s3_secret_key",
            "webdav_password" => "backup_webdav_password",
            other => return Err(format!("unknown backup secret slot `{other}`")),
        };
        let mut settings = self.load_settings();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if value.is_empty() {
            guard.db.delete_app_secret(secret_key)?;
            match slot {
                "passphrase" => settings.backup.has_passphrase = false,
                "s3_secret_key" => settings.backup.s3_has_secret_key = false,
                "webdav_password" => settings.backup.webdav_has_password = false,
                _ => {}
            }
        } else {
            guard.db.store_app_secret(
                &self.oauth_key,
                secret_key,
                value.as_bytes(),
                now_epoch_ms(),
            )?;
            match slot {
                "passphrase" => settings.backup.has_passphrase = true,
                "s3_secret_key" => settings.backup.s3_has_secret_key = true,
                "webdav_password" => settings.backup.webdav_has_password = true,
                _ => {}
            }
        }
        guard.db.save_app_settings(&settings, now_epoch_ms())?;
        Ok(())
    }

    /// Loads decrypted backup secrets transiently into memory for backup/restore operations.
    pub fn load_backup_secrets(&self) -> crate::backup_manager::BackupSecrets {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let load = |k: &str| -> String {
            guard
                .db
                .load_app_secret(&self.oauth_key, k)
                .ok()
                .flatten()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default()
        };
        crate::backup_manager::BackupSecrets {
            passphrase: load("backup_passphrase"),
            s3_secret_key: load("backup_s3_secret_key"),
            webdav_password: load("backup_webdav_password"),
        }
    }

    /// Builds a ledger callback recording outbound S3/WebDAV operations under `EgressCategory::CloudBackup`.
    pub fn make_backup_ledger_callback(
        &self,
    ) -> mail_protocol::backup_backends::BackupLedgerCallback {
        let inner = Arc::clone(&self.inner);
        Arc::new(move |host: &str, reason: &str, bytes_sent: u64, allowed: bool| {
            let guard = inner.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_epoch_ms(),
                category: EgressCategory::CloudBackup,
                target_host: host.to_owned(),
                reason: reason.to_owned(),
                bytes_sent,
                allowed,
            });
        })
    }

    /// Tests connectivity to the specified backup backend.
    pub fn test_backup_connection(
        &self,
        cfg: &mail_core::domain::BackupConfig,
        secrets: &crate::backup_manager::BackupSecrets,
    ) -> Result<String, String> {
        let cb = self.make_backup_ledger_callback();
        crate::backup_manager::test_backup_backend_connection(cfg, secrets, Some(cb))
    }

    /// Takes a WAL-checkpointed consistent staging copy under a brief lock, then performs
    /// deduplicated encrypted backup upload without holding the vault mutex.
    pub fn run_backup_now(
        &self,
        cfg: &mail_core::domain::BackupConfig,
        secrets: &crate::backup_manager::BackupSecrets,
        progress: Arc<Mutex<crate::backup_manager::BackupProgress>>,
    ) -> Result<crate::backup_manager::BackupRunReport, String> {
        let staging_dir = self
            .data_dir
            .join("tmp")
            .join(format!("backup-snap-{}", next_unique_id("bk")));
        std::fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("create backup staging dir failed: {e}"))?;

        let (staged_files, account_count, uses_master_pw) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.db.checkpoint_wal_truncate()?;
            guard.blobs.checkpoint_all_account_dbs()?;

            let mut files: Vec<(String, PathBuf)> = Vec::new();
            let acct_count = guard.db.list_accounts().map(|a| a.len()).unwrap_or(0);

            // Copy primary SQLCipher DB and vault metadata.
            if self.db_path.is_file() {
                let dst = staging_dir.join("tmail.db");
                std::fs::copy(&self.db_path, &dst)
                    .map_err(|e| format!("stage tmail.db failed: {e}"))?;
                files.push(("tmail.db".to_owned(), dst));
            }
            let meta_src = self.data_dir.join("vault_meta.json");
            if meta_src.is_file() {
                let dst = staging_dir.join("vault_meta.json");
                std::fs::copy(&meta_src, &dst)
                    .map_err(|e| format!("stage vault_meta.json failed: {e}"))?;
                files.push(("vault_meta.json".to_owned(), dst));
            }
            let uses_mp = std::fs::read_to_string(&meta_src)
                .ok()
                .is_some_and(|s| {
                    s.contains("\"user_configured\": true")
                        || s.contains("\"user_configured\":true")
                });

            // Copy per-account small-blob SQLCipher DBs.
            if let Ok(entries) = std::fs::read_dir(&self.blobs_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with("acct_") && name.ends_with(".db") && path.is_file() {
                        let dst_dir = staging_dir.join("blobs");
                        let _ = std::fs::create_dir_all(&dst_dir);
                        let dst = dst_dir.join(&name);
                        std::fs::copy(&path, &dst)
                            .map_err(|e| format!("stage {name} failed: {e}"))?;
                        files.push((format!("blobs/{name}"), dst));
                    }
                }
            }
            (files, acct_count, uses_mp)
        };

        // Collect immutable large/legacy objects (and optional quarantine) without holding the lock.
        let mut all_files = staged_files;
        crate::backup_manager::collect_dir_files_recursive(
            &self.blobs_dir.join("objects"),
            "blobs/objects",
            &mut all_files,
        );
        if cfg.include_quarantine {
            crate::backup_manager::collect_dir_files_recursive(
                &self.blobs_dir.join("quarantine"),
                "blobs/quarantine",
                &mut all_files,
            );
        }

        let ledger_cb = self.make_backup_ledger_callback();
        let backend = crate::backup_manager::build_backend_with_secrets(cfg, secrets, Some(ledger_cb))?;
        let res = crate::backup_manager::run_backup_with_backend(
            &*backend,
            &self.master_key,
            &secrets.passphrase,
            Argon2Params::default(),
            &all_files,
            account_count,
            cfg.include_quarantine,
            uses_master_pw,
            cfg.retention_count,
            &progress,
        );
        let _ = std::fs::remove_dir_all(&staging_dir);

        match &res {
            Ok(rep) => {
                let mut settings = self.load_settings();
                settings.backup.last_backup_at_ms = Some(now_epoch_ms());
                settings.backup.last_backup_snapshot_id = Some(rep.snapshot_id.clone());
                settings.backup.last_backup_status = Some(format!(
                    "OK: {} files, {} uploaded, {} reused",
                    rep.file_count, rep.uploaded_chunks, rep.reused_chunks
                ));
                let _ = self.save_settings(&settings);
                mail_core::app_log::log_info(
                    "backup",
                    &format!(
                        "snapshot {} created ({} files, {} uploaded, {} reused)",
                        rep.snapshot_id, rep.file_count, rep.uploaded_chunks, rep.reused_chunks
                    ),
                );
            }
            Err(e) => {
                let mut settings = self.load_settings();
                settings.backup.last_backup_status = Some(format!("ERR: {e}"));
                let _ = self.save_settings(&settings);
                mail_core::app_log::log_error("backup", &format!("backup failed: {e}"));
            }
        }
        res
    }

    pub fn list_backup_snapshots(
        &self,
        cfg: &mail_core::domain::BackupConfig,
        secrets: &crate::backup_manager::BackupSecrets,
    ) -> Result<Vec<mail_storage::backup_format::BackupSnapshotSummary>, String> {
        let cb = self.make_backup_ledger_callback();
        let backend = crate::backup_manager::build_backend_with_secrets(cfg, secrets, Some(cb))?;
        crate::backup_manager::list_snapshots_with_backend(&*backend, &secrets.passphrase)
    }

    pub fn verify_backup_snapshot(
        &self,
        cfg: &mail_core::domain::BackupConfig,
        secrets: &crate::backup_manager::BackupSecrets,
        storage_key: &str,
    ) -> Result<crate::backup_manager::BackupVerifyReport, String> {
        let cb = self.make_backup_ledger_callback();
        let backend = crate::backup_manager::build_backend_with_secrets(cfg, secrets, Some(cb))?;
        crate::backup_manager::verify_snapshot_with_backend(
            &*backend,
            &secrets.passphrase,
            storage_key,
        )
    }

    pub fn delete_backup_snapshot(
        &self,
        cfg: &mail_core::domain::BackupConfig,
        secrets: &crate::backup_manager::BackupSecrets,
        storage_key: &str,
    ) -> Result<(usize, usize), String> {
        let cb = self.make_backup_ledger_callback();
        let backend = crate::backup_manager::build_backend_with_secrets(cfg, secrets, Some(cb))?;
        crate::backup_manager::delete_snapshot_with_backend(
            &*backend,
            &secrets.passphrase,
            storage_key,
        )
    }

    pub fn stage_restore_snapshot(
        &self,
        cfg: &mail_core::domain::BackupConfig,
        secrets: &crate::backup_manager::BackupSecrets,
        storage_key: &str,
        progress: Arc<Mutex<crate::backup_manager::BackupProgress>>,
    ) -> Result<crate::backup_manager::StageRestoreReport, String> {
        let cb = self.make_backup_ledger_callback();
        let backend = crate::backup_manager::build_backend_with_secrets(cfg, secrets, Some(cb))?;
        let boot_path = mail_platform::bootstrap::bootstrap_config_path();
        crate::backup_manager::stage_restore_with_backend(
            &*backend,
            &secrets.passphrase,
            storage_key,
            &self.data_dir,
            &PlatformKeyring,
            Some(&boot_path),
            &progress,
        )
    }

    /// Lightweight startup metadata snapshot with zero directory tree walks (< 0.1 ms).
    pub fn data_dir_overview_fast(&self) -> DataDirOverview {
        let boot = mail_platform::bootstrap::load_bootstrap_config();
        let log_dir = mail_platform::bootstrap::resolve_log_dir(&boot);
        let main_db_bytes = std::fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
            + std::fs::metadata(self.db_path.with_file_name("tmail.db-wal"))
                .map(|m| m.len())
                .unwrap_or(0);
        DataDirOverview {
            data_dir: self.data_dir.clone(),
            default_data_dir: persistent_os_data_dir(),
            is_custom_dir: boot.custom_data_dir.is_some(),
            log_dir,
            log_enabled: boot.log_enabled,
            log_level: boot.log_level,
            log_retention_days: boot.log_retention_days,
            log_file_count: 0,
            log_total_bytes: 0,
            main_db_bytes,
            account_blob_db_bytes: 0,
            large_blob_bytes: 0,
            quarantine_bytes: 0,
            tmp_cache_bytes: 0,
            remote_image_cache_bytes: 0,
            remote_image_cache_count: 0,
            remote_image_cache_messages: 0,
        }
    }

    /// Computes both blob stats and full disk usage overview with a single 256-bucket traversal.
    pub fn blob_and_data_dir_overview(&self) -> (BlobStorageStats, DataDirOverview) {
        let boot = mail_platform::bootstrap::load_bootstrap_config();
        let log_dir = mail_platform::bootstrap::resolve_log_dir(&boot);
        let log_stats = mail_core::app_log::compute_log_dir_stats(&log_dir);
        let st = self.blob_storage_stats();
        let main_db_bytes = std::fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
            + std::fs::metadata(self.db_path.with_file_name("tmail.db-wal"))
                .map(|m| m.len())
                .unwrap_or(0);
        let tmp_dir = self.data_dir.join("tmp");
        let tmp_cache_bytes = dir_total_bytes(&tmp_dir);
        let rimg_stats = self.remote_image_cache_stats();
        let overview = DataDirOverview {
            data_dir: self.data_dir.clone(),
            default_data_dir: persistent_os_data_dir(),
            is_custom_dir: boot.custom_data_dir.is_some(),
            log_dir,
            log_enabled: boot.log_enabled,
            log_level: boot.log_level,
            log_retention_days: boot.log_retention_days,
            log_file_count: log_stats.file_count,
            log_total_bytes: log_stats.total_bytes,
            main_db_bytes,
            account_blob_db_bytes: st.account_db_bytes,
            large_blob_bytes: st.bucketed_file_bytes + st.legacy_flat_file_bytes,
            quarantine_bytes: st.quarantine_file_bytes,
            tmp_cache_bytes,
            remote_image_cache_bytes: rimg_stats.disk_bytes,
            remote_image_cache_count: rimg_stats.image_count,
            remote_image_cache_messages: rimg_stats.message_count,
        };
        (st, overview)
    }

    /// Computes live disk usage breakdown for the Data Directory & Maintenance settings card.
    pub fn data_dir_overview(&self) -> DataDirOverview {
        self.blob_and_data_dir_overview().1
    }

    /// Safely checkpoints SQLCipher databases, copies vault data to `new_dir`, verifies
    /// writability, and persists `custom_data_dir` in `bootstrap.json` (takes effect on restart).
    pub fn migrate_data_dir_to(
        &self,
        new_dir: &Path,
        copy_existing: bool,
    ) -> Result<DataDirMigrationReport, String> {
        let target = new_dir.to_path_buf();
        if target.as_os_str().is_empty() {
            return Err("Target directory path is empty.".to_owned());
        }
        if target == self.data_dir {
            return Err("Target directory is identical to current data directory.".to_owned());
        }
        std::fs::create_dir_all(&target)
            .map_err(|e| format!("create target dir `{}` failed: {e}", target.display()))?;
        let canon_src = std::fs::canonicalize(&self.data_dir).unwrap_or_else(|_| self.data_dir.clone());
        let canon_dst = std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
        if canon_dst.starts_with(&canon_src) || canon_src.starts_with(&canon_dst) {
            return Err("Cannot nest current and target data directories inside each other.".to_owned());
        }
        let probe = target.join(".tmail-write-probe");
        std::fs::write(&probe, b"ok").map_err(|e| format!("Target directory not writable: {e}"))?;
        let _ = std::fs::remove_file(&probe);

        let mut files_copied = 0usize;
        let mut bytes_copied = 0u64;
        if copy_existing {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.db.checkpoint_wal_truncate()?;
            guard.blobs.checkpoint_all_account_dbs()?;
            guard.remote_cache.checkpoint_wal_truncate()?;
            copy_dir_skip_tmp(&self.data_dir, &target, &mut files_copied, &mut bytes_copied)
                .map_err(|e| format!("copy vault files failed: {e}"))?;
        }

        let mut boot = mail_platform::bootstrap::load_bootstrap_config();
        boot.custom_data_dir = Some(target.to_string_lossy().into_owned());
        mail_platform::bootstrap::save_bootstrap_config(&boot)?;

        Ok(DataDirMigrationReport {
            previous_dir: self.data_dir.clone(),
            new_dir: target,
            files_copied,
            bytes_copied,
            requires_restart: true,
        })
    }

    /// Clears `custom_data_dir` in `bootstrap.json` so next launch uses the OS default path.
    pub fn reset_custom_data_dir(&self) -> Result<PathBuf, String> {
        let mut boot = mail_platform::bootstrap::load_bootstrap_config();
        boot.custom_data_dir = None;
        mail_platform::bootstrap::save_bootstrap_config(&boot)?;
        Ok(persistent_os_data_dir())
    }

    /// Safely clears temporary caches, stale `.tmp` files, orphan blobs, and WAL slack
    /// without deleting any messages, accounts, drafts, or settings.
    pub fn clear_caches_now(&self, clear_logs: bool) -> Result<CacheClearReport, String> {
        let mut tmp_bytes_freed = 0u64;
        let mut tmp_files_removed = 0usize;
        let tmp_dir = self.data_dir.join("tmp");
        if tmp_dir.is_dir() {
            tmp_bytes_freed = dir_total_bytes(&tmp_dir);
            if let Ok(entries) = std::fs::read_dir(&tmp_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let ok = if p.is_dir() {
                        std::fs::remove_dir_all(&p).is_ok()
                    } else {
                        std::fs::remove_file(&p).is_ok()
                    };
                    if ok {
                        tmp_files_removed += 1;
                    }
                }
            }
        }
        let orphan_tmps = remove_stale_tmp_files(&self.blobs_dir);
        tmp_files_removed += orphan_tmps.0;
        tmp_bytes_freed = tmp_bytes_freed.saturating_add(orphan_tmps.1);

        let blob_gc = self.gc_and_vacuum_all_blobs(256).unwrap_or_default();
        let (remote_images_removed, remote_images_bytes_freed) = self
            .clear_remote_image_cache_all()
            .unwrap_or((0, 0));
        let db_reclaimed_bytes = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let before = std::fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
                + std::fs::metadata(self.db_path.with_file_name("tmail.db-wal"))
                    .map(|m| m.len())
                    .unwrap_or(0);
            let _ = guard.db.checkpoint_wal_truncate();
            let _ = guard.db.optimize_stats();
            let _ = guard.db.shrink_memory();
            let after = std::fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
                + std::fs::metadata(self.db_path.with_file_name("tmail.db-wal"))
                    .map(|m| m.len())
                    .unwrap_or(0);
            before.saturating_sub(after)
        };

        let (log_files_removed, log_bytes_freed) = if clear_logs {
            let boot = mail_platform::bootstrap::load_bootstrap_config();
            let log_dir = mail_platform::bootstrap::resolve_log_dir(&boot);
            mail_core::app_log::clear_log_files(&log_dir)
        } else {
            (0, 0)
        };

        Ok(CacheClearReport {
            tmp_files_removed,
            tmp_bytes_freed,
            orphan_blobs_removed: blob_gc.orphan_rows_deleted,
            blob_bytes_reclaimed: blob_gc.bytes_before.saturating_sub(blob_gc.bytes_after),
            db_wal_bytes_reclaimed: db_reclaimed_bytes,
            remote_images_removed,
            remote_images_bytes_freed,
            log_files_removed,
            log_bytes_freed,
        })
    }

    /// Saves authorized remote PNG Data URIs into the dedicated encrypted cache bucket,
    /// strictly bound to `(account_id, message_id)`, enforcing the user's MiB quota via LRU.
    pub fn save_cached_remote_images(
        &self,
        account_id: &str,
        message_id: &str,
        resolved_data_uris: &std::collections::HashMap<String, String>,
        max_mib: u32,
    ) -> Result<(usize, usize), String> {
        use base64::Engine as _;
        if resolved_data_uris.is_empty() {
            return Ok((0, 0));
        }
        let max_bytes = u64::from(max_mib.clamp(MIN_REMOTE_IMAGE_CACHE_MIB, MAX_REMOTE_IMAGE_CACHE_MIB))
            .saturating_mul(1024 * 1024);
        let mut batch = Vec::with_capacity(resolved_data_uris.len());
        for (url, uri) in resolved_data_uris {
            let Some(b64) = uri.strip_prefix("data:image/png;base64,") else {
                continue;
            };
            let Ok(png_bytes) = base64::engine::general_purpose::STANDARD.decode(b64) else {
                continue;
            };
            let (width, height) = parse_png_ihdr_dims(&png_bytes).unwrap_or((0, 0));
            batch.push(RemoteImageCacheInput {
                url: url.clone(),
                png_bytes,
                width,
                height,
            });
        }
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .remote_cache
            .put_batch(account_id, message_id, &batch, max_bytes, now_epoch_ms())
    }

    /// Loads encrypted cached remote images bound strictly to `(account_id, message_id)`
    /// as `url -> data:image/png;base64,...` with zero network egress.
    pub fn load_cached_remote_images(
        &self,
        account_id: &str,
        message_id: &str,
    ) -> Result<std::collections::HashMap<String, String>, String> {
        use base64::Engine as _;
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rows = guard
            .remote_cache
            .get_for_message(account_id, message_id, now_epoch_ms())?;
        let mut map = std::collections::HashMap::with_capacity(rows.len());
        for entry in rows {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&entry.png_bytes);
            map.insert(entry.url, format!("data:image/png;base64,{b64}"));
        }
        Ok(map)
    }

    pub fn clear_remote_image_cache_for_message(
        &self,
        message_id: &str,
    ) -> Result<(usize, u64), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .remote_cache
            .delete_for_messages(&[message_id.to_owned()])
    }

    pub fn clear_remote_image_cache_all(&self) -> Result<(usize, u64), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remote_cache.clear_all()
    }

    pub fn enforce_remote_image_cache_quota(&self, max_mib: u32) -> Result<(usize, u64), String> {
        let max_bytes = u64::from(max_mib.clamp(MIN_REMOTE_IMAGE_CACHE_MIB, MAX_REMOTE_IMAGE_CACHE_MIB))
            .saturating_mul(1024 * 1024);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remote_cache.enforce_quota(max_bytes)
    }

    pub fn remote_image_cache_stats(&self) -> RemoteImageCacheStats {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remote_cache.stats()
    }

    /// Resets `AppSettingsRecord` to defaults while keeping all accounts, mail, PIM, and keys intact.
    pub fn reset_settings_only(&self) -> Result<AppSettingsRecord, String> {
        // Preserve current language so user isn't abruptly kicked out of their reading language.
        let defaults = AppSettingsRecord {
            language: self.load_settings().language,
            ..Default::default()
        };
        self.save_settings(&defaults)?;
        Ok(defaults)
    }

    /// Queues an atomic pre-vault factory reset inside `bootstrap.json` to run on next launch.
    pub fn schedule_factory_reset(
        &self,
        clear_logs: bool,
        reset_custom_dir: bool,
    ) -> Result<(), String> {
        let mut boot = mail_platform::bootstrap::load_bootstrap_config();
        boot.pending_reset = Some(mail_platform::bootstrap::PendingResetOp {
            target_data_dir: self.data_dir.to_string_lossy().into_owned(),
            clear_keyring: true,
            clear_logs,
            reset_custom_dir,
        });
        mail_platform::bootstrap::save_bootstrap_config(&boot)
    }
}

/// Summary of active data/log directories and disk usage breakdown.
#[derive(Debug, Clone, Default)]
pub struct DataDirOverview {
    pub data_dir: PathBuf,
    pub default_data_dir: PathBuf,
    pub is_custom_dir: bool,
    pub log_dir: PathBuf,
    pub log_enabled: bool,
    pub log_level: String,
    pub log_retention_days: u16,
    pub log_file_count: usize,
    pub log_total_bytes: u64,
    pub main_db_bytes: u64,
    pub account_blob_db_bytes: u64,
    pub large_blob_bytes: u64,
    pub quarantine_bytes: u64,
    pub tmp_cache_bytes: u64,
    pub remote_image_cache_bytes: u64,
    pub remote_image_cache_count: usize,
    pub remote_image_cache_messages: usize,
}

fn parse_png_ihdr_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        Some((w, h))
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct DataDirMigrationReport {
    pub previous_dir: PathBuf,
    pub new_dir: PathBuf,
    pub files_copied: usize,
    pub bytes_copied: u64,
    pub requires_restart: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CacheClearReport {
    pub tmp_files_removed: usize,
    pub tmp_bytes_freed: u64,
    pub orphan_blobs_removed: usize,
    pub blob_bytes_reclaimed: u64,
    pub db_wal_bytes_reclaimed: u64,
    pub remote_images_removed: usize,
    pub remote_images_bytes_freed: u64,
    pub log_files_removed: usize,
    pub log_bytes_freed: u64,
}

impl CacheClearReport {
    pub fn total_bytes_freed(&self) -> u64 {
        self.tmp_bytes_freed
            .saturating_add(self.blob_bytes_reclaimed)
            .saturating_add(self.db_wal_bytes_reclaimed)
            .saturating_add(self.remote_images_bytes_freed)
            .saturating_add(self.log_bytes_freed)
    }
}

fn dir_total_bytes(root: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total = total.saturating_add(dir_total_bytes(&p));
        } else if let Ok(m) = entry.metadata() {
            total = total.saturating_add(m.len());
        }
    }
    total
}

fn remove_stale_tmp_files(root: &Path) -> (usize, u64) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut freed = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let sub = remove_stale_tmp_files(&p);
            count += sub.0;
            freed = freed.saturating_add(sub.1);
        } else if p.is_file() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.ends_with(".tmp") {
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if std::fs::remove_file(&p).is_ok() {
                    count += 1;
                    freed = freed.saturating_add(len);
                }
            }
        }
    }
    (count, freed)
}

fn copy_dir_skip_tmp(
    src: &Path,
    dst: &Path,
    files_copied: &mut usize,
    bytes_copied: &mut u64,
) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if name_s == "tmp" || name_s.ends_with(".tmp") || name_s.ends_with("-wal") || name_s.ends_with("-shm") {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(name);
        if src_path.is_dir() {
            copy_dir_skip_tmp(&src_path, &dst_path, files_copied, bytes_copied)?;
        } else if src_path.is_file() {
            let n = std::fs::copy(&src_path, &dst_path)?;
            *files_copied += 1;
            *bytes_copied = bytes_copied.saturating_add(n);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_seeds_sqlcipher_and_searches_cjk_and_decrypts_raw_eml() {
        let dir = std::env::temp_dir().join(format!("tmail-bridge-test-{}", uuid::Uuid::new_v4()));
        let vault = LocalMailVault::open_with_backend(
            dir.clone(),
            MemoryKeyring::new(true),
            None,
        )
        .expect("open seeded vault");

        let accounts = vault.list_accounts().expect("accounts");
        assert_eq!(accounts.len(), 2);

        let hits = vault
            .search_messages(None, None, "排版兼容性", 20)
            .expect("cjk search");
        assert_eq!(hits.len(), 1);
        let eml = vault
            .load_raw_eml(&hits[0].account_id, hits[0].raw_blob_uuid.as_deref())
            .expect("decrypt raw eml");
        assert!(String::from_utf8_lossy(&eml).contains("Phase 0 Isolation Digest"));

        vault
            .queue_local_flag_mutation(
                &hits[0].account_id,
                &hits[0].id,
                PendingActionKind::MarkRead,
                false,
            )
            .unwrap();
        let queued = vault
            .queue_anonymous_reply(
                &hits[0].account_id,
                "sec-ops@corp.invalid",
                "elena@partner.invalid",
                "Re: Phase 0",
                "Received cleanly.",
                5,
            )
            .unwrap();
        assert!(vault.cancel_outbound_if_delayed(&queued.id).unwrap());
        vault.shrink_db_memory().unwrap();

        // Phase 4: seeded Infected attachment appears in quarantine list and enforces forensic export gate.
        let quarantined = vault.list_quarantined_attachments().unwrap();
        assert_eq!(quarantined.len(), 1);
        let q_id = &quarantined[0].attachment_id;
        assert!(matches!(
            vault.evaluate_attachment_open(q_id).unwrap(),
            OpenPolicyDecision::BlockedInfected { .. }
        ));
        assert!(matches!(
            vault.evaluate_attachment_forward(ScanState::Infected),
            ForwardAttachmentDecision::BlockedInfected { .. }
        ));
        let export_dir = dir.join("forensic-out");
        assert!(
            vault
                .export_quarantined_forensic(q_id, &export_dir, false, true)
                .is_err()
        );
        let rec = vault
            .export_quarantined_forensic(q_id, &export_dir, true, true)
            .unwrap();
        assert!(rec.display_filename.ends_with(".quarantine"));
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = std::fs::metadata(&rec.exported_path).unwrap().permissions();
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&rec.exported_path, perms);
        }
        assert!(vault.delete_quarantined_item(q_id).unwrap());
        assert!(vault.list_quarantined_attachments().unwrap().is_empty());

        // Phase 5: settings persistence, encrypted draft autosave, Markdown+Bcc send, move+undo, body FTS5 & EML export.
        let mut s = vault.load_settings();
        s.radius_base = 15;
        s.undo_send_delay_secs = 0;
        vault.save_settings(&s).unwrap();
        assert_eq!(vault.load_settings().radius_base, 15);

        let draft = vault
            .save_encrypted_draft(
                None,
                &hits[0].account_id,
                None,
                None,
                None,
                &["bob@partner.invalid".to_owned()],
                &[],
                &["shadow@hidden.invalid".to_owned()],
                "Phase 5 Encrypted Draft",
                ComposeBodyMode::Markdown,
                "Hello **team**\n\n> quoted [trap](https://evil.invalid)",
                &[],
                true,
                true,
            )
            .unwrap();
        assert!(vault.load_draft_body(&draft).unwrap().contains("**team**"));

        // Infected attachment forwarding must fail closed.
        assert!(
            vault
                .send_composed_email(
                    Some(&draft.id),
                    &hits[0].account_id,
                    "sec-ops@corp.invalid",
                    &["bob@partner.invalid".to_owned()],
                    &[],
                    &["shadow@hidden.invalid".to_owned()],
                    "Phase 5 Encrypted Draft",
                    ComposeBodyMode::Markdown,
                    "Hello **team**",
                    None,
                    None,
                    &[ComposeAttachmentInput {
                        filename: "bad.exe".to_owned(),
                        mime_type: "application/octet-stream".to_owned(),
                        size_bytes: 4,
                        source_blob_uuid: None,
                        inline_bytes: vec![1, 2, 3, 4],
                        keep_image_metadata: false,
                        scan_state: ScanState::Infected,
                    }],
                    true,
                    AnonymousOutboundPolicy::default(),
                    5,
                    OutboundProtectionMode::None,
                )
                .is_err()
        );

        let sent_rec = vault
            .send_composed_email(
                Some(&draft.id),
                &hits[0].account_id,
                "sec-ops@corp.invalid",
                &["bob@partner.invalid".to_owned()],
                &["carol@partner.invalid".to_owned()],
                &["shadow@hidden.invalid".to_owned()],
                "Phase 5 Clean Send",
                ComposeBodyMode::Markdown,
                "Hello **team**",
                Some("<ref@partner.invalid>"),
                None,
                &[],
                false,
                AnonymousOutboundPolicy::default(),
                5,
                OutboundProtectionMode::None,
            )
            .unwrap();
        assert!(sent_rec.recipients_json.contains("shadow@hidden.invalid"));
        let sent_raw = vault
            .load_raw_eml(&hits[0].account_id, Some(&sent_rec.raw_blob_uuid))
            .unwrap();
        let sent_str = String::from_utf8_lossy(&sent_raw);
        assert!(!sent_str.contains("shadow@hidden.invalid"));
        assert!(sent_str.contains("In-Reply-To: <ref@partner.invalid>"));
        assert!(vault.list_drafts(Some(&hits[0].account_id)).unwrap().is_empty());

        let prev_f = vault
            .move_message_folder(&hits[0].account_id, &hits[0].id, "archive")
            .unwrap()
            .unwrap();
        vault
            .undo_move_message_folder(&hits[0].id, &prev_f)
            .unwrap();
        vault
            .index_stage1_body_for_fts(&hits[0].id, "全新阶段五正文索引验证")
            .unwrap();
        assert_eq!(
            vault
                .search_messages(None, None, "正文索引", 10)
                .unwrap()
                .len(),
            1
        );
        let eml_path = vault
            .export_message_as_eml(
                &hits[0].account_id,
                hits[0].raw_blob_uuid.as_deref(),
                &hits[0].subject,
                &dir.join("eml-export"),
            )
            .unwrap();
        assert!(eml_path.exists());

        // Live closure checks: WAL bg handle works while inner UI lock is held,
        // ensure_raw_eml_or_fetch returns cached blob without network, and Stage 1
        // attachment persistence is idempotent.
        {
            let _ui_guard = vault.inner.lock().expect("hold ui lock");
            let (bg_db, _) = vault.open_bg_vault().expect("wal bg open");
            assert_eq!(bg_db.list_accounts().unwrap().len(), 2);
            assert!(bg_db.list_configured_endpoint_account_ids().unwrap().is_empty());
        }
        let (cached_bytes, new_uuid) = vault
            .ensure_raw_eml_or_fetch(
                &hits[0].account_id,
                &hits[0].id,
                hits[0].raw_blob_uuid.as_deref(),
                hits[0].uid,
            )
            .unwrap();
        assert!(!cached_bytes.is_empty());
        assert!(new_uuid.is_none());

        // V1.5-A: OpenPGP keypair + PGP/MIME send + decrypt + quarantine attachment re-scan.
        let own_pgp = vault
            .generate_account_pgp_key(&hits[0].account_id, "sec-ops@corp.invalid")
            .unwrap();
        assert!(own_pgp.has_private_key);
        let pgp_rec = vault
            .send_composed_email(
                None,
                &hits[0].account_id,
                "sec-ops@corp.invalid",
                &["sec-ops@corp.invalid".to_owned()],
                &[],
                &[],
                "Confidential RFC 9788 Subject",
                ComposeBodyMode::PlainText,
                "Encrypted inner body",
                None,
                None,
                &[ComposeAttachmentInput {
                    filename: "eicar-inner.txt".to_owned(),
                    mime_type: "text/plain".to_owned(),
                    size_bytes: 68,
                    source_blob_uuid: None,
                    inline_bytes: b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec(),
                    keep_image_metadata: false,
                    scan_state: ScanState::EngineVerifiedNoDetection,
                }],
                false,
                AnonymousOutboundPolicy::default(),
                0,
                OutboundProtectionMode::PgpMime,
            )
            .unwrap();
        let dec = vault
            .decrypt_and_rescan_message(&hits[0].account_id, &hits[0].id, Some(&pgp_rec.raw_blob_uuid))
            .unwrap();
        assert!(matches!(
            dec.signature_status,
            mail_security::openpgp::SignatureAuditStatus::Verified { .. }
        ));
        assert_eq!(
            dec.protected_headers.protected_subject.as_deref(),
            Some("Confidential RFC 9788 Subject")
        );
        assert_eq!(dec.attachments.len(), 1);
        assert_ne!(
            dec.attachments[0].scan_report.state,
            ScanState::EngineVerifiedNoDetection
        );
        if dec.attachments[0].scan_report.state == ScanState::Infected {
            assert!(dec.attachments[0].must_quarantine);
            assert!(
                vault
                    .list_quarantined_attachments()
                    .unwrap()
                    .iter()
                    .any(|q| q.filename == "eicar-inner.txt")
            );
        }
        assert!(vault.delete_pgp_key(&own_pgp.id).unwrap());

        // V1.5-B: S/MIME 4.0 cert + encrypted send + decrypt + spam filter training.
        let own_smime = vault
            .generate_account_smime_cert(&hits[0].account_id, "sec-ops@corp.invalid", "SecOps")
            .unwrap();
        let smime_rec = vault
            .send_composed_email(
                None,
                &hits[0].account_id,
                "sec-ops@corp.invalid",
                &["sec-ops@corp.invalid".to_owned()],
                &[],
                &[],
                "Confidential S/MIME Subject",
                ComposeBodyMode::PlainText,
                "Encrypted S/MIME inner body",
                None,
                None,
                &[],
                false,
                AnonymousOutboundPolicy::default(),
                0,
                OutboundProtectionMode::Smime,
            )
            .unwrap();
        let smime_dec = vault
            .decrypt_and_verify_smime_message(
                &hits[0].account_id,
                &hits[0].id,
                Some(&smime_rec.raw_blob_uuid),
            )
            .unwrap();
        assert!(matches!(
            smime_dec.signature_status,
            mail_security::openpgp::SignatureAuditStatus::Verified { .. }
        ));
        assert_eq!(
            smime_dec.protected_headers.protected_subject.as_deref(),
            Some("Confidential S/MIME Subject")
        );
        assert!(vault.delete_smime_cert(&own_smime.id).unwrap());

        let s_stats = vault
            .train_message_spam_feedback(&hits[0], "限时免费领取大奖", true)
            .unwrap();
        assert_eq!(s_stats.total_spam_docs, 1);
        let assessed = vault
            .assess_message_spam(&hits[0], "限时免费领取大奖")
            .unwrap();
        assert!(assessed.score >= 0.0);
        let srule = vault
            .add_spam_rule(SpamRuleKind::AllowSender, &hits[0].sender_address)
            .unwrap();
        assert_eq!(vault.list_spam_rules().unwrap().len(), 1);
        assert!(vault.delete_spam_rule(&srule.id).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enterprise_policy_jmap_endpoint_and_zero_leak_compliance_audit_work() {
        let dir = std::env::temp_dir().join(format!("tmail-v2a-bridge-{}", uuid::Uuid::new_v4()));
        let mut vault = LocalMailVault::open_with_backend(
            dir.clone(),
            MemoryKeyring::new(true),
            None,
        )
        .expect("open vault");

        let pol = EnterprisePolicy::load_from_toml(
            r#"
            lock_remote_content_blocked = true
            forbid_forensic_quarantine_export = true
            require_e2ee_for_domains = ["secret.partner.invalid"]
            allowed_egress_domains = ["api.fastmail.com"]
            max_attachment_size_mb = 25
            "#,
            Some("test-policy.toml".to_owned()),
        )
        .unwrap();
        vault.set_enterprise_policy_for_test(pol);

        assert!(vault
            .fetch_remote_images(&["https://cdn.example.invalid/a.png".to_owned()])
            .is_err());
        assert!(vault
            .export_quarantined_forensic("att-none", &dir.join("forensic"), true, true)
            .is_err());
        let accts = vault.list_accounts().unwrap();
        let e2ee_err = vault
            .send_composed_email(
                None,
                &accts[0].id,
                "sec-ops@corp.invalid",
                &["alice@secret.partner.invalid".to_owned()],
                &[],
                &[],
                "Unencrypted Attempt",
                ComposeBodyMode::PlainText,
                "Secret body text that must never leak",
                None,
                None,
                &[],
                false,
                AnonymousOutboundPolicy::default(),
                0,
                OutboundProtectionMode::None,
            )
            .unwrap_err();
        assert!(e2ee_err.contains("secret.partner.invalid"));

        let jmap_id = vault
            .save_jmap_account_endpoint(
                None,
                "jmap-user@fastmail.com",
                "https://api.fastmail.com/.well-known/jmap",
                "super-secret-jmap-token",
            )
            .unwrap();
        assert!(vault
            .list_configured_endpoint_account_ids()
            .contains(&jmap_id));
        assert!(vault.list_sync_cursors().unwrap().is_empty());

        let audit_path = vault
            .export_compliance_audit_json(&dir.join("audit"))
            .unwrap();
        let raw_json = std::fs::read_to_string(&audit_path).unwrap();
        assert!(raw_json.contains("tmail.compliance.audit.v1"));
        assert!(raw_json.contains("secret.partner.invalid"));
        assert!(!raw_json.contains("super-secret-jmap-token"));
        assert!(!raw_json.contains("Secret body text that must never leak"));

        assert!(vault.update_account_profile(&jmap_id, "Fastmail Work", 3).unwrap());
        let custom_id = vault
            .save_or_update_configured_account_with_label(
                None,
                Some("Self-Hosted IMAP"),
                "generic",
                "ops@selfhosted.invalid",
                "mail.selfhosted.invalid",
                993,
                "smtp.selfhosted.invalid",
                465,
                AuthMode::AppPassword,
                None,
                "custom-app-pass",
                false,
                None,
            )
            .unwrap();
        let saved_custom = vault
            .list_accounts()
            .unwrap()
            .into_iter()
            .find(|a| a.id == custom_id)
            .unwrap();
        assert_eq!(saved_custom.label, "Self-Hosted IMAP");
        let saved_ep = vault.get_account_endpoint(&custom_id).unwrap().unwrap();
        assert_eq!(saved_ep.imap_host, "mail.selfhosted.invalid");
        assert_eq!(saved_ep.smtp_port, 465);

        let folder = vault.create_custom_folder(&accts[0].id, "Receipts").unwrap();
        assert!(vault.list_folders(Some(&accts[0].id)).unwrap().iter().any(|f| f.id == folder.id));
        let seed_msgs = vault.search_messages(Some(&accts[0].id), None, "", 5).unwrap();
        assert!(!seed_msgs.is_empty());
        let target_msg_id = seed_msgs[0].id.clone();
        vault
            .move_message_folder(&accts[0].id, &target_msg_id, &folder.id)
            .unwrap();
        assert_eq!(vault.delete_custom_folder(&folder.id).unwrap(), 1);
        let tags = vault.toggle_message_tag(&target_msg_id, "Finance").unwrap();
        assert!(tags.iter().any(|t| t == "Finance"));
        vault
            .move_message_folder(&accts[0].id, &target_msg_id, "trash")
            .unwrap();
        assert!(vault.empty_folder_permanently(Some(&accts[0].id), "inbox").is_err());
        let (purged_cnt, _purged_blobs) = vault
            .empty_folder_permanently(Some(&accts[0].id), "trash")
            .unwrap();
        assert_eq!(purged_cnt, 1);

        let deleted_msgs = vault.delete_account_permanently(&jmap_id).unwrap();
        assert_eq!(deleted_msgs, 0);
        assert!(!vault.list_accounts().unwrap().iter().any(|a| a.id == jmap_id));
        let _ = vault.delete_account_permanently(&custom_id).unwrap();

        // Envelope-wrapped Master Password switch preserves seeded & saved data, purges OS keyring,
        // enforces NeedsMasterPassword startup probe, supports rotation, and round-trips to OS keyring.
        let fast_params = Argon2Params {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let kr = MemoryKeyring::new(true);
        let dir_mp =
            std::env::temp_dir().join(format!("tmail-mp-bridge-{}", uuid::Uuid::new_v4()));
        let mut mp_vault = LocalMailVault::open_with_backend(dir_mp.clone(), kr.clone(), None)
            .expect("open os keyring vault");
        let before_accounts = mp_vault.list_accounts().unwrap().len();
        assert!(before_accounts >= 1);
        assert_eq!(
            LocalMailVault::probe_startup_state_for(&dir_mp, kr.clone()).unwrap(),
            VaultStartupState::ReadyAutoUnlock
        );

        let posture = mp_vault
            .enable_or_rotate_master_password_with_backend(
                kr.clone(),
                None,
                "bridge-master-pw-1",
                fast_params,
            )
            .expect("enable wrapped master password");
        assert!(posture.user_master_password);
        assert_eq!(
            LocalMailVault::probe_startup_state_for(&dir_mp, kr.clone()).unwrap(),
            VaultStartupState::NeedsMasterPassword
        );
        assert!(LocalMailVault::open_with_backend(dir_mp.clone(), kr.clone(), None).is_err());
        assert!(
            LocalMailVault::open_with_master_password_for(dir_mp.clone(), kr.clone(), "wrong-pw")
                .is_err()
        );
        let reopened = LocalMailVault::open_with_master_password_for(
            dir_mp.clone(),
            kr.clone(),
            "bridge-master-pw-1",
        )
        .expect("unlock with master password");
        assert_eq!(reopened.list_accounts().unwrap().len(), before_accounts);

        mp_vault
            .enable_or_rotate_master_password_with_backend(
                kr.clone(),
                Some("bridge-master-pw-1"),
                "bridge-master-pw-2",
                fast_params,
            )
            .expect("rotate wrapped master password");
        assert!(LocalMailVault::open_with_master_password_for(
            dir_mp.clone(),
            kr.clone(),
            "bridge-master-pw-1"
        )
        .is_err());
        assert!(LocalMailVault::open_with_master_password_for(
            dir_mp.clone(),
            kr.clone(),
            "bridge-master-pw-2"
        )
        .is_ok());

        let back_posture = mp_vault
            .disable_master_password_to_os_keyring_with_backend(kr.clone(), "bridge-master-pw-2")
            .expect("switch back to os keyring");
        assert!(!back_posture.user_master_password);
        assert_eq!(
            LocalMailVault::probe_startup_state_for(&dir_mp, kr).unwrap(),
            VaultStartupState::ReadyAutoUnlock
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_mp);
    }

    #[test]
    fn account_identity_local_filter_engine_and_notifications_work_offline() {
        let dir = std::env::temp_dir().join(format!("tmail-v24a-bridge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let kr = MemoryKeyring::new(true);
        let vault = LocalMailVault::open_with_backend(dir.clone(), kr, None).expect("open test vault");
        let accts = vault.list_accounts().expect("accounts");
        let acct_id = accts[0].id.clone();

        let ident = vault
            .save_account_identity(&acct_id, "team@example.com, Alias@Example.com", "Best,\nAlice", true)
            .expect("save identity");
        assert_eq!(
            ident.parsed_aliases(),
            vec!["team@example.com", "alias@example.com"]
        );
        assert!(ident.signature_enabled);
        assert_eq!(vault.get_account_identity(&acct_id).unwrap(), ident);

        let msgs = vault
            .inner
            .lock()
            .unwrap()
            .db
            .list_messages(Some(&acct_id), Some("inbox"), 20)
            .unwrap();
        assert!(!msgs.is_empty());
        let target_msg = &msgs[0];
        let rule = vault
            .add_mail_filter_rule(
                Some(acct_id.clone()),
                "Tag First",
                &target_msg.sender_address,
                "",
                false,
                MailFilterActionKind::AddTag,
                "AutoSorted",
            )
            .expect("add filter rule");
        let touched = vault
            .apply_mail_filter_rules_to_folder(Some(&acct_id), "inbox")
            .expect("apply filter rules");
        assert!(touched >= 1);
        let after = vault
            .inner
            .lock()
            .unwrap()
            .db
            .list_messages(Some(&acct_id), Some("inbox"), 20)
            .unwrap();
        let updated = after.iter().find(|m| m.id == target_msg.id).unwrap();
        assert!(updated.tags_json.contains("AutoSorted"));
        assert!(
            vault
                .inner
                .lock()
                .unwrap()
                .db
                .recent_ledger_entries(20)
                .unwrap()
                .is_empty()
        );
        assert!(vault.toggle_mail_filter_rule(&rule.id, false).unwrap());
        assert!(vault.delete_mail_filter_rule(&rule.id).unwrap());

        assert_eq!(vault.flush_pending_notifications(true).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_att_rec(
        msg_id: &str,
        part_id: &str,
        filename: &str,
        mime_type: &str,
        size_bytes: u64,
        blob_uuid: Option<&str>,
    ) -> AttachmentRecord {
        AttachmentRecord {
            id: format!("{msg_id}-{part_id}"),
            message_id: msg_id.to_owned(),
            part_id: part_id.to_owned(),
            filename: filename.to_owned(),
            mime_type: mime_type.to_owned(),
            size_bytes,
            has_bidi_override: false,
            scan_state: ScanState::Unscanned,
            blob_uuid: blob_uuid.map(str::to_owned),
            sha256_hex: None,
            quarantined: false,
            scan_engine: None,
            scan_signature_version: None,
            scan_threat_name: None,
            scan_detail: None,
            scanned_at_ms: None,
        }
    }

    #[test]
    fn matches_imap_bodystructure_part_ids_to_worker_att_indices() {
        let existing = vec![make_att_rec("m1", "1.2", "nonkyc", "image/png", 25_944, None)];
        let extracted = vec![crate::worker_client::ExtractedAttachmentBlob {
            part_id: "att-0".to_owned(),
            filename: "nonkyc".to_owned(),
            mime_type: "image/png".to_owned(),
            bytes: vec![0x89; 19_456],
            truncated_or_skipped: false,
        }];
        assert_eq!(
            match_extracted_attachments_to_records("m1", &existing, &extracted),
            vec![Some(0)]
        );
    }

    #[test]
    fn preserves_already_materialized_attachment_slot_when_matching_second() {
        let existing = vec![
            make_att_rec("m1", "1.2", "a.png", "image/png", 1_000, Some("blob-a")),
            make_att_rec("m1", "1.3", "b.png", "image/png", 2_000, None),
        ];
        let extracted = vec![
            crate::worker_client::ExtractedAttachmentBlob {
                part_id: "att-0".to_owned(),
                filename: "a.png".to_owned(),
                mime_type: "image/png".to_owned(),
                bytes: vec![1u8; 750],
                truncated_or_skipped: false,
            },
            crate::worker_client::ExtractedAttachmentBlob {
                part_id: "att-1".to_owned(),
                filename: "b.png".to_owned(),
                mime_type: "image/png".to_owned(),
                bytes: vec![2u8; 1_500],
                truncated_or_skipped: false,
            },
        ];
        assert_eq!(
            match_extracted_attachments_to_records("m1", &existing, &extracted),
            vec![Some(0), Some(1)]
        );
    }

    #[test]
    fn matches_placeholder_imap_filenames_by_mime_and_numeric_part_order() {
        assert!(is_placeholder_attachment_name("part-1.2.bin"));
        assert!(is_placeholder_attachment_name("attachment.bin"));
        assert!(!is_placeholder_attachment_name("nonkyc"));

        // Deliberately stored in lexicographic DB order ("1.10" before "1.2").
        let existing = vec![
            make_att_rec("m1", "1.10", "part-1.10.bin", "application/octet-stream", 400, None),
            make_att_rec("m1", "1.2", "part-1.2.bin", "application/pdf", 4_000, None),
        ];
        let extracted = vec![
            crate::worker_client::ExtractedAttachmentBlob {
                part_id: "att-0".to_owned(),
                filename: "invoice.pdf".to_owned(),
                mime_type: "application/pdf".to_owned(),
                bytes: vec![0x25; 3_000],
                truncated_or_skipped: false,
            },
            crate::worker_client::ExtractedAttachmentBlob {
                part_id: "att-1".to_owned(),
                filename: "data.bin".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                bytes: vec![0x01; 300],
                truncated_or_skipped: false,
            },
        ];
        assert_eq!(
            match_extracted_attachments_to_records("m1", &existing, &extracted),
            vec![Some(1), Some(0)]
        );

        let existing_num = vec![
            make_att_rec("m1", "1.10", "part-1.10.bin", "application/octet-stream", 400, None),
            make_att_rec("m1", "1.2", "part-1.2.bin", "application/octet-stream", 800, None),
        ];
        let extracted_num = vec![
            crate::worker_client::ExtractedAttachmentBlob {
                part_id: "att-0".to_owned(),
                filename: "first.dat".to_owned(),
                mime_type: "text/plain".to_owned(),
                bytes: vec![b'a'; 600],
                truncated_or_skipped: false,
            },
            crate::worker_client::ExtractedAttachmentBlob {
                part_id: "att-1".to_owned(),
                filename: "second.dat".to_owned(),
                mime_type: "text/plain".to_owned(),
                bytes: vec![b'b'; 300],
                truncated_or_skipped: false,
            },
        ];
        assert_eq!(
            match_extracted_attachments_to_records("m1", &existing_num, &extracted_num),
            vec![Some(1), Some(0)]
        );
    }

    #[test]
    fn pim_vault_creates_from_message_imports_ics_vcf_and_flushes_reminders_offline() {
        let dir = std::env::temp_dir().join(format!("tmail-pim-vault-{}", uuid::Uuid::new_v4()));
        let vault =
            LocalMailVault::open_with_backend(dir.clone(), MemoryKeyring::new(true), None).unwrap();
        let msgs = vault.search_messages(None, None, "", 10).unwrap();
        assert!(!msgs.is_empty());
        let sample = &msgs[0];

        let contact = vault.add_contact_from_message(&sample.id).unwrap();
        assert_eq!(contact.email, sample.sender_address);
        assert!(vault.list_contacts("", false).unwrap().iter().any(|c| c.id == contact.id));

        let task = vault.create_task_from_message(&sample.id).unwrap();
        assert_eq!(task.source_message_id.as_deref(), Some(sample.id.as_str()));
        assert_eq!(
            vault.toggle_task_done(&task.id).unwrap(),
            Some(TaskStatus::Done)
        );

        let ev = vault.create_event_from_message(&sample.id).unwrap();
        assert_eq!(ev.source_message_id.as_deref(), Some(sample.id.as_str()));

        let vcf_bytes = vault.export_contacts_vcf().unwrap();
        assert!(vcf_bytes.contains("BEGIN:VCARD"));
        let mut sel_ids = std::collections::HashSet::new();
        sel_ids.insert(contact.id.clone());
        let sel_vcf = vault.export_contacts_vcf_by_ids(&sel_ids).unwrap();
        assert!(sel_vcf.contains(&contact.email));
        assert_eq!(
            vault
                .delete_contacts_batch(std::slice::from_ref(&contact.id))
                .unwrap(),
            1
        );
        assert!(vault.list_contacts("", false).unwrap().is_empty());
        let ics_bytes = vault.export_calendar_ics().unwrap();
        assert!(ics_bytes.contains("BEGIN:VCALENDAR"));

        // Zero network egress ledger entries generated by PIM operations.
        assert!(vault.recent_ledger_entries(20).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_blob_batch_import_refs_gc_and_account_drop_work_end_to_end() {
        let dir = std::env::temp_dir().join(format!("tmail-tiered-e2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault =
            LocalMailVault::open_with_backend(dir.clone(), MemoryKeyring::new(true), None).unwrap();

        // Import a folder with 25 EML files -> must store inside 1 acct_*.db, zero flat .bin files.
        let eml_dir = dir.join("import_eml");
        std::fs::create_dir_all(&eml_dir).unwrap();
        for i in 0..25 {
            let eml = format!(
                "From: sender{i}@example.invalid\r\nTo: me@example.invalid\r\nMessage-ID: <batch-{i}@example.invalid>\r\nSubject: Batch {i}\r\n\r\n{}",
                "Tiered encrypted storage body! ".repeat(40)
            );
            std::fs::write(eml_dir.join(format!("m{i}.eml")), eml).unwrap();
        }
        let target_acct = vault.list_accounts().unwrap()[0].id.clone();
        let imp = vault
            .import_mail_from_path(&eml_dir, Some(&target_acct), "ImportedBatch")
            .unwrap();
        assert_eq!(imp.imported, 25);

        let total_accts = vault.list_accounts().unwrap().len();
        let stats = vault.blob_storage_stats();
        assert_eq!(stats.account_db_count, total_accts);
        assert_eq!(stats.legacy_flat_file_count, 0);
        assert_eq!(stats.bucketed_file_count, 0);

        // Save a draft and verify live refs include it and draft deletion frees cleanly.
        let draft = vault
            .save_encrypted_draft(
                None,
                &target_acct,
                None,
                None,
                None,
                &["dest@example.invalid".to_owned()],
                &[],
                &[],
                "Tiered Draft",
                mail_core::domain::ComposeBodyMode::PlainText,
                "Draft body inside tiered SQLCipher blobdb",
                &[],
                true,
                true,
            )
            .unwrap();
        assert_eq!(
            vault.load_draft_body(&draft).unwrap(),
            "Draft body inside tiered SQLCipher blobdb"
        );
        let refs = vault
            .inner
            .lock()
            .unwrap()
            .db
            .list_all_live_blob_refs()
            .unwrap();
        assert!(refs.iter().any(|r| r.kind_tag == BlobKind::Draft.tag_id()
            && r.uuid == draft.body_blob_uuid.as_deref().unwrap()));
        vault.delete_draft(&draft.id).unwrap();

        // Purge imported messages and run GC + vacuum.
        let imported_ids: Vec<String> = vault
            .search_messages(Some(&target_acct), Some(&imp.target_folder_id), "", 50)
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(imported_ids.len(), 25);
        let (purged_msgs, purged_blobs) = vault.purge_messages_permanently(&imported_ids).unwrap();
        assert_eq!(purged_msgs, 25);
        assert!(purged_blobs >= 25);
        let gc = vault.gc_and_vacuum_all_blobs(128).unwrap();
        assert_eq!(gc.orphan_rows_deleted, 0);

        // Deleting account drops its acct_*.db immediately.
        let _ = vault.delete_account_permanently(&target_acct).unwrap();
        assert_eq!(vault.blob_storage_stats().account_db_count, total_accts - 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_backup_dedup_restore_cache_clear_and_reset_settings_work_e2e() {
        let root = std::env::temp_dir().join(format!("tmail-bk-e2e-{}", uuid::Uuid::new_v4()));
        let data_dir = root.join("data");
        let backup_dir = root.join("backup");
        let restore_target = root.join("restored-data");
        let kr1 = MemoryKeyring::new(true);
        let vault = LocalMailVault::open_with_backend(data_dir.clone(), kr1.clone(), None)
            .expect("open vault");
        let orig_accounts = vault.list_accounts().unwrap();
        assert!(!orig_accounts.is_empty());

        // Persist backup secrets via AEAD app_secrets.
        vault.save_backup_secret("passphrase", "e2e-backup-secret-123").unwrap();
        let loaded_secrets = vault.load_backup_secrets();
        assert_eq!(loaded_secrets.passphrase, "e2e-backup-secret-123");

        let cfg = mail_core::domain::BackupConfig {
            target_kind: mail_core::domain::BackupTargetKind::Local,
            local_dir: backup_dir.to_string_lossy().into_owned(),
            retention_count: 2,
            ..Default::default()
        };

        // First backup uploads chunks.
        let prog = Arc::new(Mutex::new(crate::backup_manager::BackupProgress::default()));
        let rep1 = vault.run_backup_now(&cfg, &loaded_secrets, Arc::clone(&prog)).unwrap();
        assert!(rep1.file_count >= 2 && rep1.uploaded_chunks >= 1);

        // Second immediate backup reuses unchanged chunks (deduplication).
        let rep2 = vault.run_backup_now(&cfg, &loaded_secrets, Arc::clone(&prog)).unwrap();
        assert!(rep2.reused_chunks >= 1);

        // List & verify snapshot.
        let snaps = vault.list_backup_snapshots(&cfg, &loaded_secrets).unwrap();
        assert_eq!(snaps.len(), 2);
        let ver = vault
            .verify_backup_snapshot(&cfg, &loaded_secrets, &snaps[0].storage_key)
            .unwrap();
        assert_eq!(ver.missing_chunks, 0);
        assert_eq!(ver.corrupt_chunks, 0);

        // Restore into a completely fresh directory + empty keyring!
        let kr2 = MemoryKeyring::new(true);
        let be = mail_protocol::backup_backends::LocalBackupBackend::new(backup_dir.clone()).unwrap();
        let boot_cfg = root.join("bootstrap.json");
        let st_rep = crate::backup_manager::stage_restore_with_backend(
            &be,
            "e2e-backup-secret-123",
            &snaps[0].storage_key,
            &restore_target,
            &kr2,
            Some(&boot_cfg),
            &prog,
        )
        .unwrap();
        assert_eq!(st_rep.files_restored, rep2.file_count);
        let boot_note = mail_platform::bootstrap::apply_pending_bootstrap_ops_at(
            &boot_cfg,
            &kr2,
            mail_storage::crypto::KEYRING_SERVICE,
            mail_storage::crypto::KEYRING_ACCOUNT,
        )
        .unwrap();
        assert!(boot_note.is_some());

        let reopened = LocalMailVault::open_with_backend(restore_target.clone(), kr2, None)
            .expect("open restored vault on fresh keyring");
        assert_eq!(reopened.list_accounts().unwrap().len(), orig_accounts.len());

        // Clear caches removes tmp files cleanly without harming data.
        let tmp_dir = vault.data_dir().join("tmp");
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::write(tmp_dir.join("junk.bin"), vec![1u8; 4096]).unwrap();
        let clear = vault.clear_caches_now(false).unwrap();
        assert!(clear.tmp_bytes_freed >= 4096);
        assert_eq!(vault.list_accounts().unwrap().len(), orig_accounts.len());

        // Reset settings keeps accounts intact.
        let mut s = vault.load_settings();
        s.dark_mode = true;
        vault.save_settings(&s).unwrap();
        let reset_s = vault.reset_settings_only().unwrap();
        assert!(!reset_s.dark_mode);
        assert_eq!(vault.list_accounts().unwrap().len(), orig_accounts.len());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn remote_image_cache_bucket_binds_to_messages_cascades_delete_and_clears() {
        let root = std::env::temp_dir().join(format!("tmail-vault-rimg-{}", uuid::Uuid::new_v4()));
        let kr = MemoryKeyring::new(true);
        let vault = LocalMailVault::open_with_backend(root.clone(), kr, None).unwrap();
        let accounts = vault.list_accounts().unwrap();
        let acct_id = accounts[0].id.clone();
        let msgs = vault.search_messages(Some(&acct_id), None, "", 5).unwrap();
        assert!(msgs.len() >= 2, "seeded vault should have at least 2 messages");
        let m1 = msgs[0].id.clone();
        let m2 = msgs[1].id.clone();

        const PNG_URI: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";
        let mut batch1 = std::collections::HashMap::new();
        batch1.insert("https://cdn.example.invalid/m1.png".to_owned(), PNG_URI.to_owned());
        let mut batch2 = std::collections::HashMap::new();
        batch2.insert("https://cdn.example.invalid/m2.png".to_owned(), PNG_URI.to_owned());

        let (s1, _) = vault.save_cached_remote_images(&acct_id, &m1, &batch1, 128).unwrap();
        let (s2, _) = vault.save_cached_remote_images(&acct_id, &m2, &batch2, 128).unwrap();
        assert_eq!((s1, s2), (1, 1));
        assert!(root.join("remote_image_cache").join("cache.db").is_file());

        // Offline load returns strictly the bound image for each message.
        let loaded_m1 = vault.load_cached_remote_images(&acct_id, &m1).unwrap();
        assert_eq!(loaded_m1.len(), 1);
        assert!(loaded_m1.contains_key("https://cdn.example.invalid/m1.png"));
        let loaded_m2 = vault.load_cached_remote_images(&acct_id, &m2).unwrap();
        assert_eq!(loaded_m2.len(), 1);
        assert!(loaded_m2.contains_key("https://cdn.example.invalid/m2.png"));

        // Permanent message purge cascades to delete ONLY m1's cached remote image.
        vault.purge_messages_permanently(&[m1.clone()]).unwrap();
        assert!(vault.load_cached_remote_images(&acct_id, &m1).unwrap().is_empty());
        assert_eq!(vault.load_cached_remote_images(&acct_id, &m2).unwrap().len(), 1);

        // Clear caches removes remaining cached remote images cleanly.
        let rep = vault.clear_caches_now(false).unwrap();
        assert_eq!(rep.remote_images_removed, 1);
        assert!(vault.load_cached_remote_images(&acct_id, &m2).unwrap().is_empty());
        assert_eq!(vault.remote_image_cache_stats().image_count, 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lazy_read_pool_backfill_and_fast_data_dir_overview_work() {
        let root = std::env::temp_dir().join(format!("tmail-vault-lazy-{}", uuid::Uuid::new_v4()));
        let kr = MemoryKeyring::new(true);
        let vault = LocalMailVault::open_with_backend(root.clone(), kr, None).unwrap();

        // read_pool starts completely empty (0 eager RO SQLCipher connections at open).
        assert_eq!(vault.read_pool.lock().unwrap().len(), 0);

        let fast = vault.data_dir_overview_fast();
        assert_eq!(fast.data_dir, root);
        assert_eq!(fast.account_blob_db_bytes, 0);
        assert_eq!(fast.large_blob_bytes, 0);

        let accounts = vault.list_accounts().unwrap();
        assert!(!accounts.is_empty());
        // After a read-only query, read_pool caches exactly 1 lazily opened RO connection.
        assert_eq!(vault.read_pool.lock().unwrap().len(), 1);

        let acct_id = &accounts[0].id;
        assert!(!vault.list_known_contact_domains_fast(acct_id).unwrap().is_empty());
        assert!(!vault.ensure_sender_domains_backfilled().unwrap());

        let (st, full) = vault.blob_and_data_dir_overview();
        assert_eq!(full.account_blob_db_bytes, st.account_db_bytes);
        assert_eq!(full.large_blob_bytes, st.bucketed_file_bytes + st.legacy_flat_file_bytes);

        let _ = std::fs::remove_dir_all(&root);
    }
}
