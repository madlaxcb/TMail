//! Non-blocking, resumable full-mailbox background sync engine (`100k-500k+` messages).
//!
//! Guarantees:
//! - Long-lived IMAP connection per account pass with a descending sequence-number window
//!   cursor (no repeated 18-RTT binary searches or multi-megabyte `UID SEARCH ALL` dumps).
//! - Exact 1:1 server flag mirroring (`\Seen` / `\Flagged`): every window issues
//!   `FETCH start:end (UID FLAGS)`, reconciles already-cached rows (skipping un-replayed
//!   local `pending_actions`), merges split untagged `FETCH` lines, and strictly uses
//!   `BODY.PEEK` so unread messages are never marked read on the server.
//! - Micro-batched SQLCipher transactions (`100` msgs/tx) with `emit_notifications = false`
//!   and passive WAL checkpoints every `2,000` messages so concurrent UI reads never block.
//! - Cooperative `pause`, `cancel`, `foreground_yield`, and adaptive exponential backoff
//!   on provider throttling (`BYE`, `THROTTLED`, `OVERQUOTA`, timeout).

use crate::imap_wire::ImapClient;
use crate::sync_engine::{build_synced_write_from_meta, connect_authenticated_imap};
use crate::tls::StrictTlsConnector;
use mail_core::EgressCategory;
use mail_core::domain::{
    BulkSyncRunStatus, FolderRecord, FolderSyncStateRecord, FullSyncBodyPolicy,
};
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::presentation::FolderKind;
use mail_storage::blob_store::{BlobKind, EncryptedBlobStore};
use mail_storage::crypto::SecretKey;
use mail_storage::db::{MailDatabase, SyncedMessageWrite};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const BULK_SEQ_WINDOW: u32 = 200;
pub const BULK_METADATA_CHUNK: usize = 100;
pub const BULK_BODY_CHUNK: usize = 5;
const WAL_CHECKPOINT_INTERVAL: u64 = 2_000;
const BACKOFF_SCHEDULE_SECS: &[u64] = &[3, 8, 20, 45, 90];

/// Cooperative control knobs shared between UI, foreground fetches, and `tmail-bulk-*` threads.
#[derive(Clone)]
pub struct BulkSyncControl {
    pub cancel: Arc<AtomicBool>,
    pub pause: Arc<AtomicBool>,
    pub foreground_yield: Arc<AtomicBool>,
    pub throttle_ms: Arc<AtomicU64>,
    pub body_policy: FullSyncBodyPolicy,
    pub include_spam_trash: bool,
    pub target_folder_id: Option<String>,
}

impl Default for BulkSyncControl {
    fn default() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            pause: Arc::new(AtomicBool::new(false)),
            foreground_yield: Arc::new(AtomicBool::new(false)),
            throttle_ms: Arc::new(AtomicU64::new(120)),
            body_policy: FullSyncBodyPolicy::HeadersOnly,
            include_spam_trash: false,
            target_folder_id: None,
        }
    }
}

/// Progress snapshot emitted after each micro-batch.
#[derive(Debug, Clone, Default)]
pub struct BulkSyncProgressEvent {
    pub account_id: String,
    pub folder_id: String,
    pub folder_label: String,
    pub status: BulkSyncRunStatus,
    pub remote_exists: u32,
    pub synced_headers: u32,
    pub synced_bodies: u32,
    pub headers_complete: bool,
    pub headers_this_run: u64,
    pub flags_reconciled: u64,
    pub rate_msgs_per_sec: u32,
    pub message: Option<String>,
}

/// Summary returned when `run_account_bulk_sync` completes, pauses, or errors out.
#[derive(Debug, Clone, Default)]
pub struct BulkSyncRunReport {
    pub status: BulkSyncRunStatus,
    pub folders_completed: usize,
    pub headers_ingested: u64,
    pub flags_reconciled: u64,
    pub bodies_archived: u64,
    pub last_error: Option<String>,
}

fn is_transient_or_throttle_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("throttl")
        || lower.contains("overquota")
        || lower.contains("rate limit")
        || lower.contains("too many")
        || lower.contains("temporary")
        || lower.contains("try again")
        || lower.contains("bye")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("unexpected eof")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
}

fn wait_if_foreground_busy(ctrl: &BulkSyncControl) -> bool {
    let mut waited_ms = 0u64;
    while ctrl.foreground_yield.load(Ordering::Relaxed) && waited_ms < 15_000 {
        if ctrl.cancel.load(Ordering::Relaxed) || ctrl.pause.load(Ordering::Relaxed) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
        waited_ms += 50;
    }
    !ctrl.cancel.load(Ordering::Relaxed) && !ctrl.pause.load(Ordering::Relaxed)
}

fn sleep_interruptible(ctrl: &BulkSyncControl, total_ms: u64) -> bool {
    let mut rem = total_ms;
    while rem > 0 {
        if ctrl.cancel.load(Ordering::Relaxed) || ctrl.pause.load(Ordering::Relaxed) {
            return false;
        }
        let step = rem.min(50);
        std::thread::sleep(Duration::from_millis(step));
        rem -= step;
    }
    !ctrl.cancel.load(Ordering::Relaxed) && !ctrl.pause.load(Ordering::Relaxed)
}

/// Locates the highest sequence number whose UID is strictly `< target_uid`.
/// Checks `seq_hint` first (O(1) fast path when no EXPUNGE occurred) and falls back to
/// ONE binary search (`<= 18` tiny probes).
fn find_resume_cursor_seq(
    client: &mut ImapClient,
    exists: u32,
    lowest_synced_uid: Option<u32>,
    last_seq_hint: Option<u32>,
) -> Result<u32, String> {
    if exists == 0 {
        return Ok(0);
    }
    let Some(min_uid) = lowest_synced_uid else {
        return Ok(exists);
    };
    if min_uid <= 1 {
        return Ok(0);
    }
    // Fast path: check `last_seq_hint` neighborhood (0 extra binary search if stable).
    if let Some(hint) = last_seq_hint {
        let clamped = hint.clamp(1, exists);
        if let Ok(pair) = client.fetch_seq_range_uid_flags(clamped, clamped.saturating_add(1).min(exists)) {
            if let Some((_, uid_lo, _, _, _)) = pair.first() {
                if *uid_lo < min_uid
                    && (pair.len() == 1 || pair[1].1 >= min_uid)
                {
                    return Ok(clamped);
                }
            }
        }
    }
    // One-time binary search to pinpoint highest seq whose UID < min_uid.
    let mut lo = 1u32;
    let mut hi = exists;
    let mut best = 0u32;
    let mut seq_supported = false;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        match client.fetch_seq_range_uid_flags(mid, mid) {
            Ok(v) if !v.is_empty() => {
                seq_supported = true;
                let mid_uid = v[0].1;
                if mid_uid < min_uid {
                    best = mid;
                    lo = mid.saturating_add(1);
                } else if mid == 1 {
                    break;
                } else {
                    hi = mid - 1;
                }
            }
            _ => {
                seq_supported = false;
                break;
            }
        }
    }
    if seq_supported {
        Ok(best)
    } else {
        Ok(0)
    }
}

fn should_sync_folder(folder: &FolderRecord, ctrl: &BulkSyncControl) -> bool {
    if folder.remote_name.trim().is_empty() || folder.remote_name.starts_with("local:") {
        return false;
    }
    if let Some(ref target) = ctrl.target_folder_id {
        return &folder.id == target;
    }
    if !ctrl.include_spam_trash && matches!(folder.kind, FolderKind::Spam | FolderKind::Trash) {
        return false;
    }
    true
}

fn folder_priority(kind: FolderKind) -> u8 {
    match kind {
        FolderKind::Inbox => 0,
        FolderKind::Sent => 1,
        FolderKind::Starred | FolderKind::Archive => 2,
        FolderKind::Custom => 3,
        FolderKind::Drafts => 4,
        FolderKind::Trash => 5,
        FolderKind::Spam => 6,
    }
}

fn body_cutoff_ms(policy: FullSyncBodyPolicy, now_ms: i64) -> Option<i64> {
    match policy {
        FullSyncBodyPolicy::HeadersOnly => None,
        FullSyncBodyPolicy::RecentBodiesDays(days) => {
            Some(now_ms.saturating_sub(i64::from(days.max(1)) * 86_400_000))
        }
        FullSyncBodyPolicy::AllBodies => None,
    }
}

/// Runs resumable full-mailbox background sync for a single IMAP account.
#[allow(clippy::too_many_arguments)]
pub fn run_account_bulk_sync<F>(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    ctrl: &BulkSyncControl,
    io_timeout: Duration,
    now_ms: i64,
    mut on_progress: F,
) -> BulkSyncRunReport
where
    F: FnMut(BulkSyncProgressEvent),
{
    let started = Instant::now();
    let mut report = BulkSyncRunReport::default();
    let mut folders = match db.list_folders(Some(account_id)) {
        Ok(f) => f,
        Err(e) => {
            report.status = BulkSyncRunStatus::Error;
            report.last_error = Some(e);
            return report;
        }
    };
    folders.retain(|f| should_sync_folder(f, ctrl));
    folders.sort_by_key(|f| (folder_priority(f.kind), f.id.clone()));
    if folders.is_empty() {
        report.status = BulkSyncRunStatus::Completed;
        return report;
    }

    let mut since_checkpoint = 0u64;
    let mut backoff_attempt = 0usize;
    let mut client_opt: Option<(ImapClient, String, String)> = None; // (client, imap_host, provider_id)
    let mut conn_logged_bytes = 0u64;
    let mut last_host = String::new();

    let live_ts = |fallback: i64| -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(fallback)
    };
    let flush_folder_ledger = |ledger_id: &mut Option<i64>,
                               folder_bytes: &mut u64,
                               conn_bytes_now: u64,
                               conn_cursor: &mut u64,
                               host: &str,
                               reason: String,
                               allowed: bool| {
        if host.is_empty() {
            return;
        }
        let delta = conn_bytes_now.saturating_sub(*conn_cursor);
        *folder_bytes = folder_bytes.saturating_add(delta);
        *conn_cursor = conn_bytes_now;
        let ts = live_ts(now_ms);
        if let Some(id) = *ledger_id {
            let _ = db.update_ledger_entry(id, ts, &reason, *folder_bytes, allowed);
        } else if let Ok(id) = db.record_ledger_entry(&OutboundLedgerEntry {
            id: 0,
            timestamp_ms: ts,
            category: EgressCategory::MailTransport,
            target_host: host.to_owned(),
            reason,
            bytes_sent: *folder_bytes,
            allowed,
        }) {
            *ledger_id = Some(id);
        }
    };

    'folder_loop: for folder in folders {
        if ctrl.cancel.load(Ordering::Relaxed) || ctrl.pause.load(Ordering::Relaxed) {
            report.status = BulkSyncRunStatus::Paused;
            break;
        }
        let mut folder_ledger_id: Option<i64> = None;
        let mut folder_bytes_sent = 0u64;

        let mut st = db
            .get_folder_sync_state(&folder.id)
            .ok()
            .flatten()
            .unwrap_or(FolderSyncStateRecord {
                folder_id: folder.id.clone(),
                account_id: account_id.to_owned(),
                uid_validity: folder.uid_validity,
                remote_exists: 0,
                synced_headers: 0,
                synced_bodies: 0,
                lowest_synced_uid: None,
                last_seq_hint: None,
                headers_complete: false,
                bodies_complete: false,
                status: BulkSyncRunStatus::Running,
                last_error: None,
                updated_at_ms: now_ms,
            });

        // If both headers and requested body policy are already finished, skip immediately.
        let need_bodies = ctrl.body_policy != FullSyncBodyPolicy::HeadersOnly;
        if st.headers_complete && (!need_bodies || st.bodies_complete) {
            report.folders_completed += 1;
            continue;
        }

        // Loop with adaptive reconnect/backoff until folder finishes or user pauses/cancels.
        let mut cursor_seq_opt: Option<u32> = None;
        let mut body_cursor_opt: Option<(i64, u32)> = None;
        let mut bodies_skipped: u64 = 0;
        loop {
            if !wait_if_foreground_busy(ctrl) {
                st.status = BulkSyncRunStatus::Paused;
                st.updated_at_ms = now_ms;
                let _ = db.upsert_folder_sync_state(&st);
                report.status = BulkSyncRunStatus::Paused;
                break 'folder_loop;
            }

            // Ensure long-lived authenticated IMAP connection.
            if client_opt.is_none() {
                match connect_authenticated_imap(
                    db,
                    connector,
                    oauth_key,
                    account_id,
                    now_ms,
                    io_timeout,
                ) {
                    Ok((c, ep, prov)) => {
                        last_host = ep.imap_host.clone();
                        conn_logged_bytes = 0;
                        client_opt = Some((c, ep.imap_host, prov));
                        backoff_attempt = 0;
                    }
                    Err(err) => {
                        if is_transient_or_throttle_error(&err)
                            && backoff_attempt < BACKOFF_SCHEDULE_SECS.len()
                        {
                            let secs = BACKOFF_SCHEDULE_SECS[backoff_attempt];
                            backoff_attempt += 1;
                            st.status = BulkSyncRunStatus::ThrottledBackoff;
                            st.last_error = Some(err.clone());
                            let _ = db.upsert_folder_sync_state(&st);
                            on_progress(BulkSyncProgressEvent {
                                account_id: account_id.to_owned(),
                                folder_id: folder.id.clone(),
                                folder_label: folder.label.clone(),
                                status: BulkSyncRunStatus::ThrottledBackoff,
                                remote_exists: st.remote_exists,
                                synced_headers: st.synced_headers,
                                synced_bodies: st.synced_bodies,
                                headers_complete: st.headers_complete,
                                headers_this_run: report.headers_ingested,
                                flags_reconciled: report.flags_reconciled,
                                rate_msgs_per_sec: 0,
                                message: Some(format!("Retrying in {secs}s: {err}")),
                            });
                            if !sleep_interruptible(ctrl, secs * 1000) {
                                report.status = BulkSyncRunStatus::Paused;
                                break 'folder_loop;
                            }
                            continue;
                        }
                        st.status = BulkSyncRunStatus::Error;
                        st.last_error = Some(err.clone());
                        let _ = db.upsert_folder_sync_state(&st);
                        report.status = BulkSyncRunStatus::Error;
                        report.last_error = Some(err);
                        break 'folder_loop;
                    }
                }
            }

            let (client, _host, provider_id) = client_opt.as_mut().unwrap();
            let is_gmail = provider_id.eq_ignore_ascii_case("gmail")
                || client.capabilities.iter().any(|c| c == "X-GM-EXT-1");
            let prov_clone = provider_id.clone();

            // Select folder & validate UIDVALIDITY.
            let sel = match client.select_folder(&folder.remote_name) {
                Ok(s) => s,
                Err(err) => {
                    flush_folder_ledger(
                        &mut folder_ledger_id,
                        &mut folder_bytes_sent,
                        client.bytes_sent,
                        &mut conn_logged_bytes,
                        &last_host,
                        format!("IMAP bulk sync [{}] SELECT failed: {err}", folder.label),
                        false,
                    );
                    if is_transient_or_throttle_error(&err) {
                        let _ = client_opt.take();
                        conn_logged_bytes = 0;
                        let secs = BACKOFF_SCHEDULE_SECS
                            .get(backoff_attempt)
                            .copied()
                            .unwrap_or(90);
                        backoff_attempt += 1;
                        on_progress(BulkSyncProgressEvent {
                            account_id: account_id.to_owned(),
                            folder_id: folder.id.clone(),
                            folder_label: folder.label.clone(),
                            status: BulkSyncRunStatus::ThrottledBackoff,
                            remote_exists: st.remote_exists,
                            synced_headers: st.synced_headers,
                            synced_bodies: st.synced_bodies,
                            headers_complete: st.headers_complete,
                            headers_this_run: report.headers_ingested,
                            flags_reconciled: report.flags_reconciled,
                            rate_msgs_per_sec: 0,
                            message: Some(format!("Reconnect in {secs}s: {err}")),
                        });
                        if !sleep_interruptible(ctrl, secs * 1000) {
                            report.status = BulkSyncRunStatus::Paused;
                            break 'folder_loop;
                        }
                        continue;
                    }
                    // Skip remote folder that no longer exists instead of aborting whole account.
                    break;
                }
            };
            st.remote_exists = sel.exists;
            // Create the live folder ledger entry immediately after SELECT so users see active
            // bulk-sync egress within < 1s (and never lose audit records on crash/abort).
            flush_folder_ledger(
                &mut folder_ledger_id,
                &mut folder_bytes_sent,
                client.bytes_sent,
                &mut conn_logged_bytes,
                &last_host,
                format!(
                    "IMAP bulk sync [{}] ({}/{} headers, running)",
                    folder.label, st.synced_headers, st.remote_exists
                ),
                true,
            );
            if st.uid_validity != 0 && sel.uid_validity != 0 && sel.uid_validity != st.uid_validity
            {
                let _ = db.invalidate_folder_uids(&folder.id, sel.uid_validity);
                st.lowest_synced_uid = None;
                st.last_seq_hint = None;
                st.headers_complete = false;
                st.bodies_complete = false;
                cursor_seq_opt = None;
                body_cursor_opt = None;
                bodies_skipped = 0;
            }
            st.uid_validity = sel.uid_validity;
            let mut updated_folder = folder.clone();
            updated_folder.uid_validity = sel.uid_validity;
            updated_folder.uid_next = sel.uid_next;
            updated_folder.highest_modseq = sel.highest_modseq;
            let _ = db.upsert_folder(&updated_folder);

            // Phase 1: Descending header & flag backfill via sequence-number window cursor.
            if !st.headers_complete {
                let mut cursor_seq = match cursor_seq_opt {
                    Some(c) => c,
                    None => match find_resume_cursor_seq(
                        client,
                        sel.exists,
                        st.lowest_synced_uid,
                        st.last_seq_hint,
                    ) {
                        Ok(c) => {
                            cursor_seq_opt = Some(c);
                            c
                        }
                        Err(err) => {
                            flush_folder_ledger(
                                &mut folder_ledger_id,
                                &mut folder_bytes_sent,
                                client.bytes_sent,
                                &mut conn_logged_bytes,
                                &last_host,
                                format!("IMAP bulk sync [{}] cursor error: {err}", folder.label),
                                false,
                            );
                            let _ = client_opt.take();
                            conn_logged_bytes = 0;
                            if is_transient_or_throttle_error(&err) {
                                let secs = BACKOFF_SCHEDULE_SECS
                                    .get(backoff_attempt)
                                    .copied()
                                    .unwrap_or(90);
                                backoff_attempt += 1;
                                if !sleep_interruptible(ctrl, secs * 1000) {
                                    report.status = BulkSyncRunStatus::Paused;
                                    break 'folder_loop;
                                }
                                continue;
                            }
                            st.status = BulkSyncRunStatus::Error;
                            st.last_error = Some(err.clone());
                            let _ = db.upsert_folder_sync_state(&st);
                            report.status = BulkSyncRunStatus::Error;
                            report.last_error = Some(err);
                            break 'folder_loop;
                        }
                    },
                };

                let mut folder_io_err: Option<String> = None;
                while cursor_seq > 0 {
                    if !wait_if_foreground_busy(ctrl) {
                        st.status = BulkSyncRunStatus::Paused;
                        st.updated_at_ms = now_ms;
                        let _ = db.upsert_folder_sync_state(&st);
                        report.status = BulkSyncRunStatus::Paused;
                        break 'folder_loop;
                    }
                    let start_seq = cursor_seq
                        .saturating_sub(BULK_SEQ_WINDOW)
                        .saturating_add(1)
                        .max(1);
                    let uid_flag_rows =
                        match client.fetch_seq_range_uid_flags(start_seq, cursor_seq) {
                            Ok(rows) => rows,
                            Err(err) => {
                                folder_io_err = Some(err);
                                break;
                            }
                        };
                    if uid_flag_rows.is_empty() {
                        cursor_seq = start_seq.saturating_sub(1);
                        cursor_seq_opt = Some(cursor_seq);
                        continue;
                    }

                    // Build authoritative flag map & reconcile already-cached rows 1:1.
                    let mut auth_flags: HashMap<u32, (bool, bool)> = HashMap::new();
                    let mut pairs_for_reconcile = Vec::with_capacity(uid_flag_rows.len());
                    let mut window_min_uid = u32::MAX;
                    for &(_, uid, seen, flagged, has_flags) in &uid_flag_rows {
                        if uid < window_min_uid {
                            window_min_uid = uid;
                        }
                        if has_flags {
                            auth_flags.insert(uid, (seen, flagged));
                            pairs_for_reconcile.push((uid, seen, flagged));
                        }
                    }

                    let rec = match db
                        .filter_missing_and_reconcile_flags(&folder.id, &pairs_for_reconcile)
                    {
                        Ok(r) => r,
                        Err(err) => {
                            folder_io_err = Some(err);
                            break;
                        }
                    };
                    report.flags_reconciled += rec.flags_updated as u64;

                    // Also ensure UIDs that came without `FLAGS` in the probe still check existence.
                    let mut missing_uids = rec.missing_uids;
                    for &(_, uid, _, _, has_flags) in &uid_flag_rows {
                        if !has_flags {
                            if db
                                .find_message_by_folder_uid(&folder.id, uid)
                                .ok()
                                .flatten()
                                .is_none()
                            {
                                missing_uids.push(uid);
                            }
                        }
                    }
                    missing_uids.reverse(); // newest-first within window

                    // Fetch metadata in micro-batches (`100` UIDs/tx) with silent notifications.
                    for chunk in missing_uids.chunks(BULK_METADATA_CHUNK) {
                        if !wait_if_foreground_busy(ctrl) {
                            st.status = BulkSyncRunStatus::Paused;
                            st.updated_at_ms = now_ms;
                            let _ = db.upsert_folder_sync_state(&st);
                            report.status = BulkSyncRunStatus::Paused;
                            break 'folder_loop;
                        }
                        let fetched = match client.fetch_uid_metadata_batch(chunk, is_gmail) {
                            Ok(f) => f,
                            Err(err) => {
                                folder_io_err = Some(err);
                                break;
                            }
                        };
                        let mut writes: Vec<SyncedMessageWrite> =
                            Vec::with_capacity(fetched.len());
                        for mut meta in fetched {
                            // Never lose `\Seen` / `\Flagged` if the metadata FETCH omitted FLAGS.
                            if !meta.has_flags {
                                if let Some(&(seen, flagged)) = auth_flags.get(&meta.uid) {
                                    meta.seen = seen;
                                    meta.flagged = flagged;
                                    meta.has_flags = true;
                                }
                            }
                            let existing_blob = meta.gm_msgid.and_then(|gm_id| {
                                db.find_message_by_gm_msgid(account_id, gm_id)
                                    .ok()
                                    .flatten()
                                    .and_then(|m| m.raw_blob_uuid)
                            });
                            if let Ok(w) = build_synced_write_from_meta(
                                db,
                                account_id,
                                &folder.id,
                                &prov_clone,
                                &meta,
                                existing_blob,
                                now_ms,
                            ) {
                                writes.push(w);
                            }
                        }
                        let (hdr_cnt, body_cnt) = db
                            .count_folder_messages_and_bodies(&folder.id)
                            .unwrap_or((st.synced_headers, st.synced_bodies));
                        st.synced_headers = hdr_cnt.saturating_add(writes.len() as u32);
                        st.synced_bodies = body_cnt;
                        st.status = BulkSyncRunStatus::Running;
                        st.last_error = None;
                        st.updated_at_ms = now_ms;

                        if let Ok(n) = db.ingest_synced_metadata_batch(
                            &folder.id,
                            &writes,
                            Some(&st),
                            false,
                            now_ms,
                        ) {
                            report.headers_ingested += n as u64;
                            since_checkpoint += n as u64;
                        }
                        if since_checkpoint >= WAL_CHECKPOINT_INTERVAL {
                            let _ = db.checkpoint_wal_passive();
                            since_checkpoint = 0;
                        }
                        flush_folder_ledger(
                            &mut folder_ledger_id,
                            &mut folder_bytes_sent,
                            client.bytes_sent,
                            &mut conn_logged_bytes,
                            &last_host,
                            format!(
                                "IMAP bulk sync [{}] ({}/{} headers, {} flags, {} bodies, running)",
                                folder.label,
                                st.synced_headers,
                                st.remote_exists,
                                report.flags_reconciled,
                                st.synced_bodies
                            ),
                            true,
                        );
                        let elapsed_s = started.elapsed().as_secs_f64().max(0.2);
                        let rate = (report.headers_ingested as f64 / elapsed_s).round() as u32;
                        on_progress(BulkSyncProgressEvent {
                            account_id: account_id.to_owned(),
                            folder_id: folder.id.clone(),
                            folder_label: folder.label.clone(),
                            status: BulkSyncRunStatus::Running,
                            remote_exists: st.remote_exists,
                            synced_headers: st.synced_headers,
                            synced_bodies: st.synced_bodies,
                            headers_complete: st.headers_complete,
                            headers_this_run: report.headers_ingested,
                            flags_reconciled: report.flags_reconciled,
                            rate_msgs_per_sec: rate,
                            message: None,
                        });
                        let throttle = ctrl.throttle_ms.load(Ordering::Relaxed).clamp(10, 2000);
                        if !sleep_interruptible(ctrl, throttle) {
                            st.status = BulkSyncRunStatus::Paused;
                            st.updated_at_ms = now_ms;
                            let _ = db.upsert_folder_sync_state(&st);
                            flush_folder_ledger(
                                &mut folder_ledger_id,
                                &mut folder_bytes_sent,
                                client.bytes_sent,
                                &mut conn_logged_bytes,
                                &last_host,
                                format!(
                                    "IMAP bulk sync [{}] ({}/{} headers, {} flags, {} bodies, paused)",
                                    folder.label,
                                    st.synced_headers,
                                    st.remote_exists,
                                    report.flags_reconciled,
                                    st.synced_bodies
                                ),
                                true,
                            );
                            report.status = BulkSyncRunStatus::Paused;
                            break 'folder_loop;
                        }
                    }
                    if folder_io_err.is_some() {
                        break;
                    }

                    // Advance persisted breakpoint strictly after the whole window succeeds.
                    if window_min_uid < u32::MAX {
                        st.lowest_synced_uid = Some(
                            st.lowest_synced_uid
                                .map_or(window_min_uid, |prev| prev.min(window_min_uid)),
                        );
                    }
                    cursor_seq = start_seq.saturating_sub(1);
                    cursor_seq_opt = Some(cursor_seq);
                    st.last_seq_hint = if cursor_seq > 0 { Some(cursor_seq) } else { None };
                    let (hdr_cnt, body_cnt) = db
                        .count_folder_messages_and_bodies(&folder.id)
                        .unwrap_or((st.synced_headers, st.synced_bodies));
                    st.synced_headers = hdr_cnt;
                    st.synced_bodies = body_cnt;
                    st.updated_at_ms = now_ms;
                    let _ = db.upsert_folder_sync_state(&st);
                }

                if let Some(err) = folder_io_err {
                    flush_folder_ledger(
                        &mut folder_ledger_id,
                        &mut folder_bytes_sent,
                        client.bytes_sent,
                        &mut conn_logged_bytes,
                        &last_host,
                        format!(
                            "IMAP bulk sync [{}] ({}/{} headers, interrupted: {err})",
                            folder.label, st.synced_headers, st.remote_exists
                        ),
                        false,
                    );
                    let _ = client_opt.take();
                    conn_logged_bytes = 0;
                    if is_transient_or_throttle_error(&err) {
                        let secs = BACKOFF_SCHEDULE_SECS
                            .get(backoff_attempt)
                            .copied()
                            .unwrap_or(90);
                        backoff_attempt += 1;
                        st.status = BulkSyncRunStatus::ThrottledBackoff;
                        st.last_error = Some(err.clone());
                        let _ = db.upsert_folder_sync_state(&st);
                        on_progress(BulkSyncProgressEvent {
                            account_id: account_id.to_owned(),
                            folder_id: folder.id.clone(),
                            folder_label: folder.label.clone(),
                            status: BulkSyncRunStatus::ThrottledBackoff,
                            remote_exists: st.remote_exists,
                            synced_headers: st.synced_headers,
                            synced_bodies: st.synced_bodies,
                            headers_complete: st.headers_complete,
                            headers_this_run: report.headers_ingested,
                            flags_reconciled: report.flags_reconciled,
                            rate_msgs_per_sec: 0,
                            message: Some(format!("Throttled/disconnected, retry in {secs}s")),
                        });
                        if !sleep_interruptible(ctrl, secs * 1000) {
                            report.status = BulkSyncRunStatus::Paused;
                            break 'folder_loop;
                        }
                        continue;
                    }
                    st.status = BulkSyncRunStatus::Error;
                    st.last_error = Some(err.clone());
                    let _ = db.upsert_folder_sync_state(&st);
                    report.status = BulkSyncRunStatus::Error;
                    report.last_error = Some(err);
                    break 'folder_loop;
                }

                st.headers_complete = true;
                st.status = if need_bodies {
                    BulkSyncRunStatus::Running
                } else {
                    BulkSyncRunStatus::Completed
                };
                st.last_error = None;
                st.updated_at_ms = now_ms;
                let _ = db.upsert_folder_sync_state(&st);
            }

            // Phase 2: Optional throttled background body archiving (strictly BODY.PEEK[]).
            // Uses keyset cursor `(date_epoch_ms, uid)` so permanently unfetchable / expunged /
            // oversized messages are skipped once rather than retried forever in an infinite loop.
            if need_bodies && !st.bodies_complete {
                let cutoff = body_cutoff_ms(ctrl.body_policy, now_ms);
                let mut body_io_err: Option<String> = None;
                let body_phase_started = std::time::Instant::now();
                let bodies_phase_start = report.bodies_archived;
                loop {
                    if !wait_if_foreground_busy(ctrl) {
                        st.status = BulkSyncRunStatus::Paused;
                        st.updated_at_ms = now_ms;
                        let _ = db.upsert_folder_sync_state(&st);
                        report.status = BulkSyncRunStatus::Paused;
                        break 'folder_loop;
                    }
                    let missing = match db.next_missing_body_batch(
                        account_id,
                        &folder.id,
                        cutoff,
                        body_cursor_opt,
                        BULK_BODY_CHUNK,
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            body_io_err = Some(err);
                            break;
                        }
                    };
                    if missing.is_empty() {
                        st.bodies_complete = true;
                        break;
                    }
                    for (msg_id, uid, date_epoch_ms) in missing {
                        if !wait_if_foreground_busy(ctrl) {
                            st.status = BulkSyncRunStatus::Paused;
                            st.updated_at_ms = now_ms;
                            let _ = db.upsert_folder_sync_state(&st);
                            report.status = BulkSyncRunStatus::Paused;
                            break 'folder_loop;
                        }
                        match client.fetch_uid_raw_eml(uid) {
                            Ok(raw_bytes) => {
                                match blobs.put_blob(account_id, BlobKind::RawMessage, &raw_bytes) {
                                    Ok(receipt) => {
                                        let _ = db.update_message_raw_blob(
                                            &msg_id,
                                            &receipt.uuid,
                                            None,
                                        );
                                        report.bodies_archived += 1;
                                        st.synced_bodies = st.synced_bodies.saturating_add(1);
                                    }
                                    Err(_) => {
                                        bodies_skipped = bodies_skipped.saturating_add(1);
                                    }
                                }
                                body_cursor_opt = Some((date_epoch_ms, uid));
                            }
                            Err(err) => {
                                if is_transient_or_throttle_error(&err) {
                                    body_io_err = Some(err);
                                    break;
                                }
                                // Non-transient error (expunged UID, oversized >25 MiB, server NO):
                                // advance cursor past this message so Phase 2 never loops forever.
                                bodies_skipped = bodies_skipped.saturating_add(1);
                                body_cursor_opt = Some((date_epoch_ms, uid));
                            }
                        }
                    }
                    if body_io_err.is_some() {
                        break;
                    }
                    st.updated_at_ms = now_ms;
                    let _ = db.upsert_folder_sync_state(&st);
                    let skip_tag = if bodies_skipped > 0 {
                        format!(", {bodies_skipped} skipped")
                    } else {
                        String::new()
                    };
                    flush_folder_ledger(
                        &mut folder_ledger_id,
                        &mut folder_bytes_sent,
                        client.bytes_sent,
                        &mut conn_logged_bytes,
                        &last_host,
                        format!(
                            "IMAP bulk sync [{}] ({}/{} headers, {} bodies{skip_tag}, running)",
                            folder.label, st.synced_headers, st.remote_exists, st.synced_bodies
                        ),
                        true,
                    );
                    let body_elapsed_s = body_phase_started.elapsed().as_secs_f64().max(0.2);
                    let body_rate = (report
                        .bodies_archived
                        .saturating_sub(bodies_phase_start) as f64
                        / body_elapsed_s)
                        .round() as u32;
                    on_progress(BulkSyncProgressEvent {
                        account_id: account_id.to_owned(),
                        folder_id: folder.id.clone(),
                        folder_label: folder.label.clone(),
                        status: BulkSyncRunStatus::Running,
                        remote_exists: st.remote_exists,
                        synced_headers: st.synced_headers,
                        synced_bodies: st.synced_bodies,
                        headers_complete: true,
                        headers_this_run: report.headers_ingested,
                        flags_reconciled: report.flags_reconciled,
                        rate_msgs_per_sec: body_rate,
                        message: None,
                    });
                    if !sleep_interruptible(ctrl, 250) {
                        st.status = BulkSyncRunStatus::Paused;
                        st.updated_at_ms = now_ms;
                        let _ = db.upsert_folder_sync_state(&st);
                        flush_folder_ledger(
                            &mut folder_ledger_id,
                            &mut folder_bytes_sent,
                            client.bytes_sent,
                            &mut conn_logged_bytes,
                            &last_host,
                            format!(
                                "IMAP bulk sync [{}] ({}/{} headers, {} bodies{skip_tag}, paused)",
                                folder.label, st.synced_headers, st.remote_exists, st.synced_bodies
                            ),
                            true,
                        );
                        report.status = BulkSyncRunStatus::Paused;
                        break 'folder_loop;
                    }
                }
                if let Some(err) = body_io_err {
                    flush_folder_ledger(
                        &mut folder_ledger_id,
                        &mut folder_bytes_sent,
                        client.bytes_sent,
                        &mut conn_logged_bytes,
                        &last_host,
                        format!(
                            "IMAP bulk sync [{}] body fetch error: {err}",
                            folder.label
                        ),
                        false,
                    );
                    let _ = client_opt.take();
                    conn_logged_bytes = 0;
                    if is_transient_or_throttle_error(&err) {
                        let secs = BACKOFF_SCHEDULE_SECS
                            .get(backoff_attempt)
                            .copied()
                            .unwrap_or(90);
                        backoff_attempt += 1;
                        if !sleep_interruptible(ctrl, secs * 1000) {
                            report.status = BulkSyncRunStatus::Paused;
                            break 'folder_loop;
                        }
                        continue;
                    }
                    st.status = BulkSyncRunStatus::Error;
                    st.last_error = Some(err.clone());
                    let _ = db.upsert_folder_sync_state(&st);
                    report.status = BulkSyncRunStatus::Error;
                    report.last_error = Some(err);
                    break 'folder_loop;
                }
            }

            st.status = BulkSyncRunStatus::Completed;
            st.last_error = None;
            st.updated_at_ms = now_ms;
            let _ = db.upsert_folder_sync_state(&st);
            let skip_tag = if bodies_skipped > 0 {
                format!(", {bodies_skipped} skipped")
            } else {
                String::new()
            };
            flush_folder_ledger(
                &mut folder_ledger_id,
                &mut folder_bytes_sent,
                client.bytes_sent,
                &mut conn_logged_bytes,
                &last_host,
                format!(
                    "IMAP bulk sync [{}] ({}/{} headers, {} flags, {} bodies{skip_tag}, done)",
                    folder.label,
                    st.synced_headers,
                    st.remote_exists,
                    report.flags_reconciled,
                    st.synced_bodies
                ),
                true,
            );
            report.folders_completed += 1;
            on_progress(BulkSyncProgressEvent {
                account_id: account_id.to_owned(),
                folder_id: folder.id.clone(),
                folder_label: folder.label.clone(),
                status: BulkSyncRunStatus::Completed,
                remote_exists: st.remote_exists,
                synced_headers: st.synced_headers,
                synced_bodies: st.synced_bodies,
                headers_complete: st.headers_complete,
                headers_this_run: report.headers_ingested,
                flags_reconciled: report.flags_reconciled,
                rate_msgs_per_sec: 0,
                message: None,
            });
            break;
        }
    }

    if let Some((mut client, host, _)) = client_opt.take() {
        if last_host.is_empty() {
            last_host = host;
        }
        client.logout();
        let _ = (conn_logged_bytes, last_host);
    }
    let _ = db.checkpoint_wal_passive();
    if report.status == BulkSyncRunStatus::Idle {
        report.status = BulkSyncRunStatus::Completed;
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::domain::{
        AccountEndpointRecord, AccountRecord, AuthMode, PendingAction, PendingActionKind, TlsMode,
    };
    use mail_core::presentation::AccountSyncState;
    use mail_storage::credentials::StoredAccountSecret;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    fn test_tls_pair() -> (Arc<ServerConfig>, StrictTlsConnector) {
        let cert = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let connector = StrictTlsConnector::with_custom_root_store(Arc::new(roots)).unwrap();
        (Arc::new(server_cfg), connector)
    }

    #[test]
    fn bulk_sync_mirrors_read_flags_handles_split_fetch_resumes_and_reconciles() {
        let (server_cfg, connector) = test_tls_pair();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Shared server flag state: uid -> (seen, flagged).
        // Even UIDs start read (`\Seen`), odd UIDs start unread; every 10th is `\Flagged`.
        let total_msgs = 450u32;
        let server_flags: Arc<Mutex<HashMap<u32, (bool, bool)>>> = Arc::new(Mutex::new(
            (1..=total_msgs)
                .map(|u| (u, (u % 2 == 0, u % 10 == 0)))
                .collect(),
        ));
        let sf_bg = Arc::clone(&server_flags);
        let srv_handle = std::thread::spawn(move || {
            // Accept up to 3 sequential connections (initial paused run, resume run, reconcile run).
            for _conn_idx in 0..3 {
                let Ok((tcp, _)) = listener.accept() else {
                    break;
                };
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let tls = StreamOwned::new(conn, tcp);
                let mut reader = BufReader::new(tls);
                let _ = reader.get_mut().write_all(b"* OK [CAPABILITY IMAP4rev1] Mock\r\n");
                let _ = reader.get_mut().flush();
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trim = line.trim();
                    let Some((tag, rest)) = trim.split_once(' ') else {
                        break;
                    };
                    let upper = rest.to_ascii_uppercase();
                    if upper.starts_with("CAPABILITY") {
                        let _ = write!(reader.get_mut(), "* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n");
                    } else if upper.starts_with("LOGIN") {
                        let _ = write!(reader.get_mut(), "{tag} OK logged in\r\n");
                    } else if upper.starts_with("SELECT") {
                        let _ = write!(
                            reader.get_mut(),
                            "* {total_msgs} EXISTS\r\n* OK [UIDVALIDITY 77] ok\r\n* OK [UIDNEXT {}] ok\r\n{tag} OK [READ-WRITE] select\r\n",
                            total_msgs + 1
                        );
                    } else if upper.starts_with("FETCH ") {
                        let range_part = rest.split_whitespace().nth(1).unwrap_or("1:1");
                        let (lo_s, hi_s) = range_part.split_once(':').unwrap_or((range_part, range_part));
                        let lo: u32 = lo_s.parse().unwrap_or(1);
                        let hi: u32 = hi_s.parse().unwrap_or(lo);
                        let guard = sf_bg.lock().unwrap();
                        for seq in lo..=hi.min(total_msgs) {
                            let (seen, flagged) = guard.get(&seq).copied().unwrap_or((false, false));
                            let mut fl = Vec::new();
                            if seen {
                                fl.push("\\Seen");
                            }
                            if flagged {
                                fl.push("\\Flagged");
                            }
                            // Split UID and FLAGS across two untagged FETCH lines for even seqs
                            // to verify split-response merging never loses `\Seen`!
                            if seq % 2 == 0 {
                                let _ = write!(
                                    reader.get_mut(),
                                    "* {seq} FETCH (UID {seq})\r\n* {seq} FETCH (FLAGS ({}))\r\n",
                                    fl.join(" ")
                                );
                            } else {
                                let _ = write!(
                                    reader.get_mut(),
                                    "* {seq} FETCH (UID {seq} FLAGS ({}))\r\n",
                                    fl.join(" ")
                                );
                            }
                        }
                        let _ = write!(reader.get_mut(), "{tag} OK fetch done\r\n");
                    } else if upper.starts_with("UID FETCH ") {
                        let uids_part = rest.split_whitespace().nth(2).unwrap_or("");
                        let guard = sf_bg.lock().unwrap();
                        for u_str in uids_part.split(',') {
                            let Ok(u) = u_str.parse::<u32>() else {
                                continue;
                            };
                            let (seen, flagged) = guard.get(&u).copied().unwrap_or((false, false));
                            let mut fl = Vec::new();
                            if seen {
                                fl.push("\\Seen");
                            }
                            if flagged {
                                fl.push("\\Flagged");
                            }
                            // Deliberately omit FLAGS on every 4th message to verify overlay from UID FLAGS!
                            let flags_seg = if u % 4 == 0 {
                                String::new()
                            } else {
                                format!(" FLAGS ({})", fl.join(" "))
                            };
                            let _ = write!(
                                reader.get_mut(),
                                "* {u} FETCH (UID {u}{flags_seg} INTERNALDATE \"16-Dec-2026 08:15:00 +0000\" ENVELOPE (\"Wed, 16 Dec 2026 08:15:00 +0000\" \"Msg {u}\" ((\"Alice\" NIL \"alice\" \"example.invalid\")) NIL NIL ((\"Bob\" NIL \"bob\" \"example.invalid\")) NIL NIL NIL \"<m-{u}@example.invalid>\") BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 16 1))\r\n"
                            );
                        }
                        let _ = write!(reader.get_mut(), "{tag} OK uid fetch done\r\n");
                    } else if upper.starts_with("LOGOUT") {
                        let _ = write!(reader.get_mut(), "* BYE\r\n{tag} OK bye\r\n");
                        let _ = reader.get_mut().flush();
                        break;
                    } else {
                        let _ = write!(reader.get_mut(), "{tag} OK ignored\r\n");
                    }
                    let _ = reader.get_mut().flush();
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("tmail-bulk-imap-{}", uuid::Uuid::new_v4()));
        let db_key = SecretKey::random().unwrap();
        let oauth_key = SecretKey::random().unwrap();
        let blob_key = SecretKey::random().unwrap();
        let db = MailDatabase::open_encrypted(&dir.join("tmail.db"), &db_key).unwrap();
        let blobs = EncryptedBlobStore::new(&dir.join("blobs"), blob_key).unwrap();
        db.upsert_account(&AccountRecord {
            id: "a1".to_owned(),
            label: "Bulk".to_owned(),
            email: "u@example.invalid".to_owned(),
            provider_id: "custom".to_owned(),
            color_index: 0,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 100,
        })
        .unwrap();
        db.upsert_account_endpoint(&AccountEndpointRecord {
            account_id: "a1".to_owned(),
            imap_host: "localhost".to_owned(),
            imap_port: port,
            imap_tls: TlsMode::ImplicitTls,
            smtp_host: "localhost".to_owned(),
            smtp_port: 465,
            smtp_tls: TlsMode::ImplicitTls,
            auth_mode: AuthMode::AppPassword,
            oauth_client_id: None,
            oauth_testing_mode: false,
            sent_folder_override: None,
        })
        .unwrap();
        db.store_account_secret(
            &oauth_key,
            "a1",
            &StoredAccountSecret::AppPassword {
                username: "u@example.invalid".to_owned(),
                password: "pw".to_owned(),
            },
            100,
        )
        .unwrap();
        db.upsert_folder(&FolderRecord {
            id: "a1:inbox".to_owned(),
            account_id: "a1".to_owned(),
            remote_name: "INBOX".to_owned(),
            label: "Inbox".to_owned(),
            kind: FolderKind::Inbox,
            uid_validity: 77,
            uid_next: total_msgs + 1,
            highest_modseq: 0,
            unread_count: 0,
            total_count: 0,
        })
        .unwrap();

        // Run 1: pause after first batch.
        let ctrl1 = BulkSyncControl::default();
        ctrl1.throttle_ms.store(10, Ordering::Relaxed);
        let pause_flag = Arc::clone(&ctrl1.pause);
        let r1 = run_account_bulk_sync(
            &db,
            &blobs,
            &connector,
            &oauth_key,
            "a1",
            &ctrl1,
            Duration::from_secs(5),
            1000,
            |ev| {
                if ev.headers_this_run >= 100 {
                    pause_flag.store(true, Ordering::Relaxed);
                }
            },
        );
        assert_eq!(r1.status, BulkSyncRunStatus::Paused);
        let st_mid = db.get_folder_sync_state("a1:inbox").unwrap().unwrap();
        assert!(!st_mid.headers_complete);
        let led_mid = db.recent_ledger_entries(10).unwrap();
        assert_eq!(led_mid.len(), 1, "mid-run pause must already have 1 live ledger row");
        assert!(led_mid[0].bytes_sent > 0);
        assert!(led_mid[0].reason.contains("paused"));
        let mid_bytes = led_mid[0].bytes_sent;

        // Run 2: resume cleanly to completion (0 duplicates, 0 missed, 0 notifications).
        let ctrl2 = BulkSyncControl::default();
        ctrl2.throttle_ms.store(10, Ordering::Relaxed);
        let r2 = run_account_bulk_sync(
            &db,
            &blobs,
            &connector,
            &oauth_key,
            "a1",
            &ctrl2,
            Duration::from_secs(5),
            2000,
            |_| {},
        );
        assert_eq!(r2.status, BulkSyncRunStatus::Completed);
        assert_eq!(db.count_folder_messages_and_bodies("a1:inbox").unwrap().0, total_msgs);
        assert!(db.list_pending_notifications().unwrap().is_empty());
        let led_after_r2 = db.recent_ledger_entries(10).unwrap();
        assert_eq!(led_after_r2.len(), 2, "each folder sync session writes 1 ledger row");
        assert!(led_after_r2[0].bytes_sent > mid_bytes.min(1));
        assert!(led_after_r2[0].reason.contains("done"));

        // Verify 1:1 flag accuracy across ALL 450 messages (even = read, odd = unread, %10 = starred)!
        for uid in 1..=total_msgs {
            let m = db.get_message_by_id(&format!("a1:inbox-uid-{uid}")).unwrap().unwrap();
            let expected_unread = uid % 2 != 0;
            let expected_starred = uid % 10 == 0;
            assert_eq!(
                m.unread, expected_unread,
                "UID {uid} unread mismatch (expected {expected_unread}, got {})",
                m.unread
            );
            assert_eq!(
                m.starred, expected_starred,
                "UID {uid} starred mismatch"
            );
        }

        // Run 3: mark UID 1 and UID 3 read on server; protect UID 3 with a pending local action;
        // reset headers_complete to force a reconciliation pass.
        {
            let mut g = server_flags.lock().unwrap();
            g.insert(1, (true, false));
            g.insert(3, (true, false));
        }
        db.enqueue_pending_action(&PendingAction {
            id: "pa-3".to_owned(),
            account_id: "a1".to_owned(),
            message_id: "a1:inbox-uid-3".to_owned(),
            kind: PendingActionKind::MarkUnread,
            payload_json: "{}".to_owned(),
            idempotency_key: "idem-pa-3".to_owned(),
            attempts: 0,
            created_at_ms: 2500,
        })
        .unwrap();
        let mut st_re = db.get_folder_sync_state("a1:inbox").unwrap().unwrap();
        st_re.headers_complete = false;
        st_re.lowest_synced_uid = None;
        st_re.last_seq_hint = None;
        db.upsert_folder_sync_state(&st_re).unwrap();

        let ctrl3 = BulkSyncControl::default();
        ctrl3.throttle_ms.store(10, Ordering::Relaxed);
        let r3 = run_account_bulk_sync(
            &db,
            &blobs,
            &connector,
            &oauth_key,
            "a1",
            &ctrl3,
            Duration::from_secs(5),
            3000,
            |_| {},
        );
        assert_eq!(r3.status, BulkSyncRunStatus::Completed);
        assert_eq!(r3.flags_reconciled, 1);
        assert!(!db.get_message_by_id("a1:inbox-uid-1").unwrap().unwrap().unread);
        assert!(db.get_message_by_id("a1:inbox-uid-3").unwrap().unwrap().unread);

        let _ = srv_handle.join();
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_sync_phase2_skips_unfetchable_uids_without_infinite_loop() {
        let (server_cfg, connector) = test_tls_pair();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body_fetch_calls = Arc::new(AtomicU64::new(0));
        let body_fetch_calls_srv = Arc::clone(&body_fetch_calls);

        let srv_handle = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, sock);
            tls.write_all(b"* OK [CAPABILITY IMAP4rev1] Mock\r\n").unwrap();
            tls.flush().unwrap();
            let mut reader = BufReader::new(tls);
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim();
                let mut parts = trimmed.splitn(2, ' ');
                let tag = parts.next().unwrap_or("A0");
                let cmd = parts.next().unwrap_or("");
                let upper = cmd.to_ascii_uppercase();
                let w = reader.get_mut();
                if upper.starts_with("LOGIN ") {
                    let _ = write!(w, "{tag} OK LOGIN\r\n");
                } else if upper.starts_with("SELECT ") {
                    let _ = write!(
                        w,
                        "* 4 EXISTS\r\n* OK [UIDVALIDITY 77]\r\n* OK [UIDNEXT 5]\r\n{tag} OK SELECT\r\n"
                    );
                } else if upper.starts_with("UID FETCH ") && upper.contains("BODY.PEEK[]") {
                    body_fetch_calls_srv.fetch_add(1, Ordering::Relaxed);
                    let uid_num: u32 = cmd
                        .split_whitespace()
                        .nth(2)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    if uid_num == 3 {
                        // Simulate permanently expunged/unreadable UID returning NO.
                        let _ = write!(w, "{tag} NO message expunged\r\n");
                    } else {
                        let raw = format!("From: a@example.invalid\r\nSubject: Msg {uid_num}\r\n\r\nBody {uid_num}\r\n");
                        let _ = write!(
                            w,
                            "* {uid_num} FETCH (UID {uid_num} BODY[] {{{}}}\r\n{raw})\r\n{tag} OK FETCH\r\n",
                            raw.len()
                        );
                    }
                } else if upper == "LOGOUT" {
                    let _ = write!(w, "* BYE\r\n{tag} OK LOGOUT\r\n");
                    let _ = w.flush();
                    break;
                } else {
                    let _ = write!(w, "{tag} OK\r\n");
                }
                let _ = w.flush();
            }
        });

        let dir = std::env::temp_dir().join(format!("tmail-bulk-p2-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_key = SecretKey::from_bytes([0x51u8; 32]);
        let blob_key = SecretKey::from_bytes([0x52u8; 32]);
        let oauth_key = SecretKey::from_bytes([0x53u8; 32]);
        let db = MailDatabase::open_encrypted(&dir.join("m.db"), &db_key).unwrap();
        let blobs = EncryptedBlobStore::new(&dir.join("blobs"), blob_key).unwrap();

        db.upsert_account(&AccountRecord {
            id: "a1".to_owned(),
            label: "QQ".to_owned(),
            email: "u@example.invalid".to_owned(),
            provider_id: "qq".to_owned(),
            sync_state: AccountSyncState::Synced,
            color_index: 0,
            sent_policy_override: None,
            created_at_ms: 1000,
        })
        .unwrap();
        db.upsert_account_endpoint(&AccountEndpointRecord {
            account_id: "a1".to_owned(),
            imap_host: "localhost".to_owned(),
            imap_port: port,
            imap_tls: TlsMode::ImplicitTls,
            smtp_host: "localhost".to_owned(),
            smtp_port: 465,
            smtp_tls: TlsMode::ImplicitTls,
            auth_mode: AuthMode::AppPassword,
            oauth_client_id: None,
            oauth_testing_mode: false,
            sent_folder_override: None,
        })
        .unwrap();
        db.store_account_secret(
            &oauth_key,
            "a1",
            &StoredAccountSecret::AppPassword {
                username: "u@example.invalid".to_owned(),
                password: "pw".to_owned(),
            },
            1000,
        )
        .unwrap();
        db.upsert_folder(&FolderRecord {
            id: "a1:inbox".to_owned(),
            account_id: "a1".to_owned(),
            remote_name: "INBOX".to_owned(),
            label: "Inbox".to_owned(),
            kind: FolderKind::Inbox,
            uid_validity: 77,
            uid_next: 5,
            highest_modseq: 0,
            unread_count: 0,
            total_count: 4,
        })
        .unwrap();
        // Pre-seed 4 headers (headers_complete = true) so bulk sync enters Phase 2 directly.
        for uid in 1..=4u32 {
            let msg = mail_core::domain::MessageRecord {
                id: format!("a1:inbox-uid-{uid}"),
                account_id: "a1".to_owned(),
                folder_id: "a1:inbox".to_owned(),
                uid: Some(uid),
                gm_msgid: None,
                gm_thrid: None,
                message_id: Some(format!("<m{uid}@example.invalid>")),
                in_reply_to: None,
                references_header: None,
                thread_id: format!("t-{uid}"),
                subject: format!("Sub {uid}"),
                sender_name: "S".to_owned(),
                sender_address: "s@example.invalid".to_owned(),
                recipients_json: "[]".to_owned(),
                date_epoch_ms: 1_700_000_000_000 + i64::from(uid) * 1000,
                time_label: "12:00".to_owned(),
                date_group: "Today".to_owned(),
                preview: String::new(),
                tags_json: "[]".to_owned(),
                spf_pass: true,
                dkim_pass: true,
                dmarc_pass: true,
                unread: false,
                starred: false,
                has_attachments: false,
                phishing_warning: false,
                scan_state: None,
                mime_plan_version: 1,
                mime_plan_json: None,
                raw_blob_uuid: None,
                reparse_version: 1,
            };
            db.upsert_message(&msg, "").unwrap();
        }
        db.upsert_folder_sync_state(&FolderSyncStateRecord {
            folder_id: "a1:inbox".to_owned(),
            account_id: "a1".to_owned(),
            uid_validity: 77,
            remote_exists: 4,
            synced_headers: 4,
            synced_bodies: 0,
            lowest_synced_uid: Some(1),
            last_seq_hint: None,
            headers_complete: true,
            bodies_complete: false,
            status: BulkSyncRunStatus::Running,
            last_error: None,
            updated_at_ms: 1000,
        })
        .unwrap();

        let mut ctrl = BulkSyncControl::default();
        ctrl.body_policy = FullSyncBodyPolicy::AllBodies;
        let rep = run_account_bulk_sync(
            &db,
            &blobs,
            &connector,
            &oauth_key,
            "a1",
            &ctrl,
            Duration::from_secs(5),
            2000,
            |_| {},
        );
        assert_eq!(rep.status, BulkSyncRunStatus::Completed);
        assert_eq!(rep.bodies_archived, 3);
        assert_eq!(body_fetch_calls.load(Ordering::Relaxed), 4, "must attempt each UID once, never loop");
        let st = db.get_folder_sync_state("a1:inbox").unwrap().unwrap();
        assert!(st.bodies_complete);
        let led = db.recent_ledger_entries(5).unwrap();
        assert!(led[0].reason.contains("1 skipped"));
        assert!(led[0].reason.contains("done"));

        let _ = srv_handle.join();
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
