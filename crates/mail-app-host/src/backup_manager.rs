//! High-level end-to-end encrypted backup, verification, pruning, and staged restore
//! orchestration shared between `TmailShell` and the locked `VaultGateHost`.

use mail_core::domain::BackupConfig;
use mail_platform::bootstrap::{PendingRestoreOp, load_bootstrap_config_from, save_bootstrap_config_to};
use mail_platform::keyring::OsKeyringBackend;
use mail_protocol::backup_backends::{
    BackupLedgerCallback, BackupStorageBackend, MAX_BACKUP_OBJECT_BYTES, build_backup_backend,
    validate_rel_key,
};
use mail_protocol::updater::CURRENT_APP_VERSION;
use mail_storage::backup_format::{
    BackupRepoHeader, BackupSnapshotFileEntry, BackupSnapshotManifest, BackupSnapshotSummary,
    CHUNK_SIZE_BYTES, StreamingSha256, chunk_storage_key, decode_chunk, encode_chunk,
    init_repo_header, new_short_id, open_snapshot_manifest, seal_snapshot_manifest,
    sha256_hex_bytes, snapshot_storage_key, unlock_repo_header,
};
use mail_storage::crypto::{Argon2Params, KEYRING_ACCOUNT, KEYRING_SERVICE, SecretKey};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const REPO_HEADER_KEY: &str = "repo.tmbk.json";
const SNAPSHOTS_PREFIX: &str = "snapshots/";
const CHUNKS_PREFIX: &str = "chunks/";

/// Decrypted backup secrets held transiently in memory (never written into settings JSON).
#[derive(Clone, Default)]
pub struct BackupSecrets {
    pub passphrase: String,
    pub s3_secret_key: String,
    pub webdav_password: String,
}

#[derive(Debug, Clone, Default)]
pub struct BackupProgress {
    pub phase: String,
    pub current_file: String,
    pub done_files: usize,
    pub total_files: usize,
    pub uploaded_chunks: usize,
    pub reused_chunks: usize,
    pub bytes_uploaded: u64,
}

#[derive(Debug, Clone)]
pub struct BackupRunReport {
    pub snapshot_id: String,
    pub storage_key: String,
    pub file_count: usize,
    pub total_plain_bytes: u64,
    pub uploaded_chunks: usize,
    pub reused_chunks: usize,
    pub bytes_uploaded: u64,
    pub pruned_snapshots: usize,
    pub orphan_chunks_deleted: usize,
}

#[derive(Debug, Clone)]
pub struct BackupVerifyReport {
    pub snapshot_id: String,
    pub total_chunks: usize,
    pub checked_chunks: usize,
    pub missing_chunks: usize,
    pub corrupt_chunks: usize,
}

#[derive(Debug, Clone)]
pub struct StageRestoreReport {
    pub snapshot_id: String,
    pub staged_dir: PathBuf,
    pub target_data_dir: PathBuf,
    pub files_restored: usize,
    pub bytes_restored: u64,
    pub vault_uses_master_password: bool,
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn short_id() -> String {
    new_short_id()
}

fn set_progress(progress: &Arc<Mutex<BackupProgress>>, f: impl FnOnce(&mut BackupProgress)) {
    if let Ok(mut p) = progress.lock() {
        f(&mut p);
    }
}

/// Tests connectivity to the configured backup backend (Local / S3 / WebDAV).
pub fn test_backup_backend_connection(
    cfg: &BackupConfig,
    secrets: &BackupSecrets,
    ledger: Option<BackupLedgerCallback>,
) -> Result<String, String> {
    let backend = build_backup_backend(
        cfg,
        Some(&secrets.s3_secret_key),
        Some(&secrets.webdav_password),
        ledger,
    )?;
    backend.test_connection()
}

/// Creates a deduplicated, end-to-end encrypted snapshot from a pre-staged file list.
#[allow(clippy::too_many_arguments)]
pub fn run_backup_with_backend(
    backend: &dyn BackupStorageBackend,
    master_key: &SecretKey,
    passphrase: &str,
    argon2_params: Argon2Params,
    staged_files: &[(String, PathBuf)],
    account_count: usize,
    include_quarantine: bool,
    vault_uses_master_password: bool,
    retention_count: u16,
    progress: &Arc<Mutex<BackupProgress>>,
) -> Result<BackupRunReport, String> {
    if passphrase.trim().is_empty() {
        return Err("Backup encryption passphrase is required.".to_owned());
    }
    let now_ms = now_epoch_ms();
    set_progress(progress, |p| {
        p.phase = "unlocking-repo".to_owned();
        p.total_files = staged_files.len();
    });

    // 1) Initialize or unlock remote `repo.tmbk.json`.
    let (repo_id, chunk_key) = if backend.exists(REPO_HEADER_KEY)? {
        let raw_hdr = backend.get_bytes(REPO_HEADER_KEY, 256 * 1024)?;
        let header: BackupRepoHeader = serde_json::from_slice(&raw_hdr)
            .map_err(|e| format!("parse remote repo.tmbk.json failed: {e}"))?;
        let unlocked = unlock_repo_header(&header, passphrase)?;
        (unlocked.header.repo_id, unlocked.chunk_key)
    } else {
        let (header, chunk_key) = init_repo_header(passphrase, master_key, argon2_params, now_ms)?;
        let raw_hdr = serde_json::to_vec_pretty(&header)
            .map_err(|e| format!("serialize repo.tmbk.json failed: {e}"))?;
        backend.put_bytes(REPO_HEADER_KEY, &raw_hdr)?;
        (header.repo_id, chunk_key)
    };

    // 2) Chunk, deduplicate, encrypt, and upload every file.
    let mut uploaded_chunks = 0usize;
    let mut reused_chunks = 0usize;
    let mut bytes_uploaded = 0u64;
    let mut total_plain_bytes = 0u64;
    let mut manifest_files = Vec::with_capacity(staged_files.len());
    let mut known_existing_chunks: HashSet<String> = HashSet::new();

    for (idx, (rel_path, abs_path)) in staged_files.iter().enumerate() {
        let clean_rel = validate_rel_key(rel_path)?;
        set_progress(progress, |p| {
            p.phase = "uploading".to_owned();
            p.current_file = clean_rel.clone();
            p.done_files = idx;
        });

        let mut file = File::open(abs_path)
            .map_err(|e| format!("open backup source `{}` failed: {e}", abs_path.display()))?;
        let mut chunk_ids = Vec::new();
        let mut file_hasher = StreamingSha256::new();
        let mut file_size = 0u64;
        let mut buf = vec![0u8; CHUNK_SIZE_BYTES];

        loop {
            let n = read_up_to_full(&mut file, &mut buf)
                .map_err(|e| format!("read backup source `{clean_rel}` failed: {e}"))?;
            if n == 0 && file_size > 0 {
                break;
            }
            let slice = &buf[..n];
            file_hasher.update(slice);
            file_size = file_size.saturating_add(n as u64);

            let (chunk_id, frame) = encode_chunk(&repo_id, &chunk_key, slice)?;
            let ckey = chunk_storage_key(&chunk_id)?;
            let already_there = if known_existing_chunks.contains(&chunk_id) {
                true
            } else {
                backend.exists(&ckey)?
            };
            if already_there {
                reused_chunks += 1;
                known_existing_chunks.insert(chunk_id.clone());
            } else {
                backend.put_bytes(&ckey, &frame)?;
                uploaded_chunks += 1;
                bytes_uploaded = bytes_uploaded.saturating_add(frame.len() as u64);
                known_existing_chunks.insert(chunk_id.clone());
            }
            chunk_ids.push(chunk_id);
            set_progress(progress, |p| {
                p.uploaded_chunks = uploaded_chunks;
                p.reused_chunks = reused_chunks;
                p.bytes_uploaded = bytes_uploaded;
            });
            if n == 0 {
                break;
            }
        }

        total_plain_bytes = total_plain_bytes.saturating_add(file_size);
        let file_sha256_hex = file_hasher.finalize_hex();
        manifest_files.push(BackupSnapshotFileEntry {
            rel_path: clean_rel,
            size_bytes: file_size,
            file_sha256_hex,
            chunk_ids,
        });
    }

    // 3) Commit encrypted snapshot manifest atomically.
    set_progress(progress, |p| {
        p.phase = "committing".to_owned();
        p.done_files = staged_files.len();
    });
    let snapshot_id = short_id();
    let manifest = BackupSnapshotManifest {
        snapshot_id: snapshot_id.clone(),
        repo_id: repo_id.clone(),
        app_version: CURRENT_APP_VERSION.to_owned(),
        created_at_ms: now_ms,
        host_os: std::env::consts::OS.to_owned(),
        account_count,
        includes_quarantine: include_quarantine,
        vault_uses_master_password,
        total_plain_bytes,
        files: manifest_files,
    };
    let sealed_manifest = seal_snapshot_manifest(&repo_id, &chunk_key, &manifest)?;
    let snap_key = snapshot_storage_key(now_ms, &snapshot_id);
    backend.put_bytes(&snap_key, &sealed_manifest)?;

    // 4) Prune snapshots beyond retention_count and GC orphan chunks.
    set_progress(progress, |p| {
        p.phase = "pruning".to_owned();
    });
    let (pruned_snapshots, orphan_chunks_deleted) =
        prune_and_gc_backend(backend, &repo_id, &chunk_key, retention_count).unwrap_or((0, 0));

    set_progress(progress, |p| {
        p.phase = "done".to_owned();
        p.current_file.clear();
    });
    Ok(BackupRunReport {
        snapshot_id,
        storage_key: snap_key,
        file_count: staged_files.len(),
        total_plain_bytes,
        uploaded_chunks,
        reused_chunks,
        bytes_uploaded,
        pruned_snapshots,
        orphan_chunks_deleted,
    })
}

/// Lists and decrypts all snapshot summaries in the configured backup repository.
pub fn list_snapshots_with_backend(
    backend: &dyn BackupStorageBackend,
    passphrase: &str,
) -> Result<Vec<BackupSnapshotSummary>, String> {
    if !backend.exists(REPO_HEADER_KEY)? {
        return Ok(Vec::new());
    }
    let raw_hdr = backend.get_bytes(REPO_HEADER_KEY, 256 * 1024)?;
    let header: BackupRepoHeader = serde_json::from_slice(&raw_hdr)
        .map_err(|e| format!("parse repo.tmbk.json failed: {e}"))?;
    let unlocked = unlock_repo_header(&header, passphrase)?;

    let mut keys = backend.list_prefix(SNAPSHOTS_PREFIX)?;
    keys.retain(|k| k.ends_with(".tmbk"));
    let mut summaries = Vec::new();
    for key in keys {
        if let Ok(raw_snap) = backend.get_bytes(&key, MAX_BACKUP_OBJECT_BYTES) {
            if let Ok(m) =
                open_snapshot_manifest(&unlocked.header.repo_id, &unlocked.chunk_key, &raw_snap)
            {
                summaries.push(BackupSnapshotSummary {
                    snapshot_id: m.snapshot_id,
                    storage_key: key,
                    app_version: m.app_version,
                    created_at_ms: m.created_at_ms,
                    host_os: m.host_os,
                    account_count: m.account_count,
                    file_count: m.files.len(),
                    total_plain_bytes: m.total_plain_bytes,
                    includes_quarantine: m.includes_quarantine,
                });
            }
        }
    }
    summaries.sort_by_key(|b| std::cmp::Reverse(b.created_at_ms));
    Ok(summaries)
}

/// Deletes a single snapshot and garbage-collects any unreferenced chunks.
pub fn delete_snapshot_with_backend(
    backend: &dyn BackupStorageBackend,
    passphrase: &str,
    storage_key: &str,
) -> Result<(usize, usize), String> {
    let raw_hdr = backend.get_bytes(REPO_HEADER_KEY, 256 * 1024)?;
    let header: BackupRepoHeader = serde_json::from_slice(&raw_hdr)
        .map_err(|e| format!("parse repo.tmbk.json failed: {e}"))?;
    let unlocked = unlock_repo_header(&header, passphrase)?;
    backend.delete(storage_key)?;
    let (_, orphans) = prune_and_gc_backend(backend, &unlocked.header.repo_id, &unlocked.chunk_key, u16::MAX)?;
    Ok((1, orphans))
}

/// Verifies chunk existence and full AEAD + HMAC integrity for one snapshot.
pub fn verify_snapshot_with_backend(
    backend: &dyn BackupStorageBackend,
    passphrase: &str,
    storage_key: &str,
) -> Result<BackupVerifyReport, String> {
    let raw_hdr = backend.get_bytes(REPO_HEADER_KEY, 256 * 1024)?;
    let header: BackupRepoHeader = serde_json::from_slice(&raw_hdr)
        .map_err(|e| format!("parse repo.tmbk.json failed: {e}"))?;
    let unlocked = unlock_repo_header(&header, passphrase)?;
    let raw_snap = backend.get_bytes(storage_key, MAX_BACKUP_OBJECT_BYTES)?;
    let manifest =
        open_snapshot_manifest(&unlocked.header.repo_id, &unlocked.chunk_key, &raw_snap)?;

    let mut unique_chunks = HashSet::new();
    for f in &manifest.files {
        for cid in &f.chunk_ids {
            unique_chunks.insert(cid.clone());
        }
    }
    let total_chunks = unique_chunks.len();
    let mut checked = 0usize;
    let mut missing = 0usize;
    let mut corrupt = 0usize;

    for cid in unique_chunks {
        let key = chunk_storage_key(&cid)?;
        match backend.get_bytes(&key, MAX_BACKUP_OBJECT_BYTES) {
            Ok(frame) => {
                checked += 1;
                if decode_chunk(&unlocked.header.repo_id, &unlocked.chunk_key, &cid, &frame).is_err()
                {
                    corrupt += 1;
                }
            }
            Err(_) => {
                missing += 1;
            }
        }
    }
    Ok(BackupVerifyReport {
        snapshot_id: manifest.snapshot_id,
        total_chunks,
        checked_chunks: checked,
        missing_chunks: missing,
        corrupt_chunks: corrupt,
    })
}

/// Downloads, decrypts, and SHA-256 verifies a snapshot into a staging directory,
/// optionally restores the unwrapped `master_key` into `keyring_backend` (when the
/// backed-up vault used OS keyring auto-unlock), and queues `pending_restore` in `bootstrap_path`.
#[allow(clippy::too_many_arguments)]
pub fn stage_restore_with_backend<B: OsKeyringBackend>(
    backend: &dyn BackupStorageBackend,
    passphrase: &str,
    storage_key: &str,
    target_data_dir: &Path,
    keyring_backend: &B,
    bootstrap_path: Option<&Path>,
    progress: &Arc<Mutex<BackupProgress>>,
) -> Result<StageRestoreReport, String> {
    let raw_hdr = backend.get_bytes(REPO_HEADER_KEY, 256 * 1024)?;
    let header: BackupRepoHeader = serde_json::from_slice(&raw_hdr)
        .map_err(|e| format!("parse repo.tmbk.json failed: {e}"))?;
    let unlocked = unlock_repo_header(&header, passphrase)?;
    let raw_snap = backend.get_bytes(storage_key, MAX_BACKUP_OBJECT_BYTES)?;
    let manifest =
        open_snapshot_manifest(&unlocked.header.repo_id, &unlocked.chunk_key, &raw_snap)?;

    let parent = target_data_dir
        .parent()
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("create restore parent dir `{}` failed: {e}", parent.display()))?;
    let staged_dir = parent.join(format!("tmail-restore-staging-{}", manifest.snapshot_id));
    if staged_dir.exists() {
        let _ = fs::remove_dir_all(&staged_dir);
    }
    fs::create_dir_all(&staged_dir)
        .map_err(|e| format!("create restore staging dir failed: {e}"))?;

    set_progress(progress, |p| {
        p.phase = "restoring".to_owned();
        p.total_files = manifest.files.len();
    });

    let mut bytes_restored = 0u64;
    for (idx, entry) in manifest.files.iter().enumerate() {
        let clean_rel = validate_rel_key(&entry.rel_path)?;
        set_progress(progress, |p| {
            p.current_file = clean_rel.clone();
            p.done_files = idx;
        });
        let dst = staged_dir.join(&clean_rel);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)
                .map_err(|e| format!("create restored subdir `{}` failed: {e}", p.display()))?;
        }
        let mut out_file = File::create(&dst)
            .map_err(|e| format!("create restored file `{clean_rel}` failed: {e}"))?;
        let mut hasher = StreamingSha256::new();
        let mut written = 0u64;
        for cid in &entry.chunk_ids {
            let ckey = chunk_storage_key(cid)?;
            let frame = backend.get_bytes(&ckey, MAX_BACKUP_OBJECT_BYTES)?;
            let plain = decode_chunk(&unlocked.header.repo_id, &unlocked.chunk_key, cid, &frame)?;
            out_file
                .write_all(&plain)
                .map_err(|e| format!("write restored file `{clean_rel}` failed: {e}"))?;
            hasher.update(&plain);
            written = written.saturating_add(plain.len() as u64);
        }
        let actual_sha = hasher.finalize_hex();
        if !actual_sha.eq_ignore_ascii_case(&entry.file_sha256_hex) {
            let _ = fs::remove_dir_all(&staged_dir);
            return Err(format!(
                "SHA-256 verification failed restoring `{clean_rel}`"
            ));
        }
        if written != entry.size_bytes {
            let _ = fs::remove_dir_all(&staged_dir);
            return Err(format!(
                "size mismatch restoring `{clean_rel}` (got {written}, expected {})",
                entry.size_bytes
            ));
        }
        bytes_restored = bytes_restored.saturating_add(written);
    }

    // Re-seed OS keyring when restored vault used automatic OS-keyring unlock.
    if !manifest.vault_uses_master_password && keyring_backend.is_available() {
        keyring_backend.store_secret(
            KEYRING_SERVICE,
            KEYRING_ACCOUNT,
            unlocked.master_key.as_bytes(),
        )?;
    }

    if let Some(boot_path) = bootstrap_path {
        let mut boot = load_bootstrap_config_from(boot_path);
        boot.pending_restore = Some(PendingRestoreOp {
            staged_dir: staged_dir.to_string_lossy().into_owned(),
            target_data_dir: target_data_dir.to_string_lossy().into_owned(),
        });
        save_bootstrap_config_to(boot_path, &boot)?;
    }

    set_progress(progress, |p| {
        p.phase = "done".to_owned();
        p.done_files = manifest.files.len();
    });

    Ok(StageRestoreReport {
        snapshot_id: manifest.snapshot_id,
        staged_dir,
        target_data_dir: target_data_dir.to_path_buf(),
        files_restored: manifest.files.len(),
        bytes_restored,
        vault_uses_master_password: manifest.vault_uses_master_password,
    })
}

fn prune_and_gc_backend(
    backend: &dyn BackupStorageBackend,
    repo_id: &str,
    chunk_key: &SecretKey,
    retention_count: u16,
) -> Result<(usize, usize), String> {
    let keep = usize::from(retention_count.max(1));
    let mut snap_keys = backend.list_prefix(SNAPSHOTS_PREFIX)?;
    snap_keys.retain(|k| k.ends_with(".tmbk"));
    let mut metas: Vec<(i64, String, HashSet<String>)> = Vec::new();
    for key in snap_keys {
        if let Ok(raw) = backend.get_bytes(&key, MAX_BACKUP_OBJECT_BYTES) {
            if let Ok(m) = open_snapshot_manifest(repo_id, chunk_key, &raw) {
                let mut refs = HashSet::new();
                for f in m.files {
                    for cid in f.chunk_ids {
                        refs.insert(cid);
                    }
                }
                metas.push((m.created_at_ms, key, refs));
            }
        }
    }
    metas.sort_by_key(|b| std::cmp::Reverse(b.0));

    let mut pruned = 0usize;
    let mut live_chunks: HashSet<String> = HashSet::new();
    for (idx, (_, key, refs)) in metas.into_iter().enumerate() {
        if idx < keep {
            live_chunks.extend(refs);
        } else if backend.delete(&key).is_ok() {
            pruned += 1;
        }
    }

    let mut orphans_deleted = 0usize;
    if let Ok(all_chunk_keys) = backend.list_prefix(CHUNKS_PREFIX) {
        for ckey in all_chunk_keys {
            if !ckey.ends_with(".tmbk") {
                continue;
            }
            let cid = Path::new(&ckey)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if !cid.is_empty() && !live_chunks.contains(cid) && backend.delete(&ckey).is_ok() {
                orphans_deleted += 1;
            }
        }
    }
    Ok((pruned, orphans_deleted))
}

fn read_up_to_full(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Validates and copies immutable files under `root` relative to `base_prefix` (e.g. `blobs/objects`).
pub fn collect_dir_files_recursive(
    root: &Path,
    base_prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".tmp") || name.ends_with("-wal") || name.ends_with("-shm") {
            continue;
        }
        let rel = if base_prefix.is_empty() {
            name
        } else {
            format!("{base_prefix}/{name}")
        };
        if path.is_dir() {
            collect_dir_files_recursive(&path, &rel, out);
        } else if path.is_file() {
            out.push((rel, path));
        }
    }
}

/// Helper to build a `BackupStorageBackend` using `mail_protocol::backup_backends`.
pub fn build_backend_with_secrets(
    cfg: &BackupConfig,
    secrets: &BackupSecrets,
    ledger: Option<BackupLedgerCallback>,
) -> Result<Box<dyn BackupStorageBackend>, String> {
    build_backup_backend(
        cfg,
        Some(&secrets.s3_secret_key),
        Some(&secrets.webdav_password),
        ledger,
    )
}

/// Convenience helper for verifying `sha256_hex_bytes` callers without pulling `sha2`.
pub fn hash_bytes_hex(bytes: &[u8]) -> String {
    sha256_hex_bytes(bytes)
}
