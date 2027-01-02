//! Quota-controlled windowed IMAP4rev1 sync coordinator, UIDVALIDITY recovery,
//! Gmail deduplication, offline pending_actions replay, and IDLE reconnect.

use crate::auth_results::evaluate_auth_results_for_sender;
use crate::imap_wire::{ImapClient, ImapFetchedMetadata, ImapFolderListItem};
use crate::oauth2::{OAuthProviderConfig, refresh_oauth_token_detailed};
use crate::tls::StrictTlsConnector;
use mail_core::EgressCategory;
use mail_core::domain::{
    AccountEndpointRecord, AttachmentRecord, AuthMode, FolderRecord, MessageRecord,
    PendingAction, PendingActionKind, SyncFailureRecord,
};
use mail_core::ledger::{AuthResultsVerdict, OutboundLedgerEntry};
use mail_core::presentation::{AccountSyncState, FolderKind};
use mail_storage::blob_store::{BlobKind, EncryptedBlobStore};
use mail_storage::credentials::StoredAccountSecret;
use mail_storage::crypto::SecretKey;
use mail_storage::db::MailDatabase;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdleWatchOutcome {
    NewMailDetected,
    TimedOut,
    IdleNotSupported,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowSyncReport {
    pub folders_synced: usize,
    pub metadata_upserted: usize,
    pub deduplicated_gm_msgid: usize,
    pub uidvalidity_resets: usize,
    pub pending_replayed: usize,
    pub backfill_remaining: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveProtocolAuth {
    Password {
        username: String,
        password: String,
    },
    XOAuth2 {
        username: String,
        access_token: String,
    },
}

/// Resolves usable IMAP/SMTP auth material, transparently refreshing expiring OAuth2 tokens
/// and logging any refresh outbound connection into `outbound_ledger`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_account_auth(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    provider_id: &str,
    endpoint: &AccountEndpointRecord,
    now_ms: i64,
    timeout: Duration,
) -> Result<ActiveProtocolAuth, String> {
    let secret = db
        .load_account_secret(oauth_key, account_id)?
        .ok_or_else(|| format!("missing credentials for account `{account_id}`"))?;

    match &secret {
        StoredAccountSecret::AppPassword { username, password } => {
            Ok(ActiveProtocolAuth::Password {
                username: username.clone(),
                password: password.clone(),
            })
        }
        StoredAccountSecret::OAuth2 {
            username,
            access_token,
            refresh_token,
            expires_at_ms,
            issued_at_ms,
            testing_mode,
        } => {
            // Refresh 60 seconds early to prevent mid-session auth failures.
            if *expires_at_ms > now_ms + 60_000 {
                return Ok(ActiveProtocolAuth::XOAuth2 {
                    username: username.clone(),
                    access_token: access_token.clone(),
                });
            }
            if refresh_token.trim().is_empty() {
                let _ = db.update_account_sync_state(account_id, AccountSyncState::NeedsReauth);
                return Err("OAuth2 refresh token missing; reauthorization required".to_owned());
            }
            let client_id = endpoint
                .oauth_client_id
                .clone()
                .unwrap_or_default();
            let cfg = match provider_id.to_ascii_lowercase().as_str() {
                "outlook" => OAuthProviderConfig::outlook(client_id),
                _ => OAuthProviderConfig::gmail(client_id, *testing_mode),
            };
            match refresh_oauth_token_detailed(connector, &cfg, refresh_token, timeout) {
                Ok(receipt) => {
                    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                        id: 0,
                        timestamp_ms: now_ms,
                        category: EgressCategory::OAuth2,
                        target_host: receipt.target_host,
                        reason: format!("OAuth2 token refresh for {account_id}"),
                        bytes_sent: receipt.bytes_sent,
                        allowed: true,
                    });
                    let new_refresh = receipt
                        .bundle
                        .refresh_token
                        .clone()
                        .unwrap_or_else(|| refresh_token.clone());
                    let new_exp = now_ms + receipt.bundle.expires_in_secs * 1000;
                    db.store_account_secret(
                        oauth_key,
                        account_id,
                        &StoredAccountSecret::OAuth2 {
                            username: username.clone(),
                            access_token: receipt.bundle.access_token.clone(),
                            refresh_token: new_refresh,
                            expires_at_ms: new_exp,
                            issued_at_ms: *issued_at_ms,
                            testing_mode: *testing_mode,
                        },
                        now_ms,
                    )?;
                    Ok(ActiveProtocolAuth::XOAuth2 {
                        username: username.clone(),
                        access_token: receipt.bundle.access_token.clone(),
                    })
                }
                Err(err) => {
                    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                        id: 0,
                        timestamp_ms: now_ms,
                        category: EgressCategory::OAuth2,
                        target_host: err.target_host,
                        reason: format!("OAuth2 token refresh failed for {account_id}: {}", err.message),
                        bytes_sent: err.bytes_sent,
                        allowed: false,
                    });
                    let _ = db.update_account_sync_state(account_id, AccountSyncState::NeedsReauth);
                    Err(format!("OAuth2 refresh failed (re-auth required): {}", err.message))
                }
            }
        }
    }
}

pub fn connect_authenticated_imap(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    now_ms: i64,
    timeout: Duration,
) -> Result<(ImapClient, AccountEndpointRecord, String), String> {
    let accounts = db.list_accounts()?;
    let acct = accounts
        .into_iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| format!("account `{account_id}` not found"))?;
    let endpoint = db
        .get_account_endpoint(account_id)?
        .ok_or_else(|| format!("endpoint missing for `{account_id}`"))?;
    let auth = resolve_account_auth(
        db,
        connector,
        oauth_key,
        account_id,
        &acct.provider_id,
        &endpoint,
        now_ms,
        timeout,
    )?;

    let mut client = match ImapClient::connect(
        connector,
        &endpoint.imap_host,
        endpoint.imap_port,
        endpoint.imap_tls,
        timeout,
    ) {
        Ok(c) => c,
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host.clone(),
                reason: format!("IMAP connect failed: {err}"),
                bytes_sent: 0,
                allowed: false,
            });
            let _ = db.update_account_sync_state(account_id, AccountSyncState::Offline);
            return Err(err);
        }
    };

    let auth_res = match (&endpoint.auth_mode, &auth) {
        (AuthMode::OAuth2Pkce, ActiveProtocolAuth::XOAuth2 { username, access_token }) => {
            client.authenticate_xoauth2(username, access_token)
        }
        (_, ActiveProtocolAuth::Password { username, password }) => {
            client.login(username, password)
        }
        (_, ActiveProtocolAuth::XOAuth2 { username, access_token }) => {
            client.authenticate_xoauth2(username, access_token)
        }
    };
    if let Err(err) = auth_res {
        let sent = client.bytes_sent;
        client.logout();
        let _ = db.record_ledger_entry(&OutboundLedgerEntry {
            id: 0,
            timestamp_ms: now_ms,
            category: EgressCategory::MailTransport,
            target_host: endpoint.imap_host.clone(),
            reason: format!("IMAP authentication failed: {err}"),
            bytes_sent: sent,
            allowed: false,
        });
        let _ = db.update_account_sync_state(account_id, AccountSyncState::NeedsReauth);
        return Err(err);
    }

    Ok((client, endpoint, acct.provider_id))
}

/// Performs windowed reverse-order metadata sync (default latest 200 per inbox) without
/// downloading message bodies, handles `UIDVALIDITY` resets, and replays `pending_actions`.
#[allow(clippy::too_many_arguments)]
pub fn sync_account_window(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    window_size: usize,
    timeout: Duration,
    now_ms: i64,
) -> Result<WindowSyncReport, String> {
    let _ = db.update_account_sync_state(account_id, AccountSyncState::Syncing);
    let res = sync_account_window_inner(
        db,
        connector,
        oauth_key,
        account_id,
        window_size,
        timeout,
        now_ms,
    );
    if res.is_err() {
        // Never leave an account stuck in `Syncing` after a protocol/network failure
        // (preserve `NeedsReauth` or `Offline` if already set by auth/connect).
        if let Ok(accts) = db.list_accounts() {
            if accts
                .into_iter()
                .find(|a| a.id == account_id)
                .is_some_and(|a| a.sync_state == AccountSyncState::Syncing)
            {
                let _ = db.update_account_sync_state(account_id, AccountSyncState::Offline);
            }
        }
    }
    res
}

fn fetch_latest_window_uids_safe(
    client: &mut ImapClient,
    exists: u32,
    batch_cap: usize,
) -> Result<(Vec<u32>, usize), String> {
    if exists == 0 {
        return Ok((Vec::new(), 0));
    }
    // For ALL accounts, fetch only the newest `batch_cap` (default 200) UIDs via
    // sequence-number range `FETCH <start>:<exists> (UID)` so no account ever dumps
    // thousands of historical UIDs onto a single `* SEARCH` line.
    let start_seq = exists
        .saturating_sub(batch_cap as u32)
        .saturating_add(1)
        .max(1);
    match client.fetch_seq_range_uids(start_seq, exists) {
        Ok(mut uids) if !uids.is_empty() => {
            uids.reverse();
            let remaining = (exists as usize).saturating_sub(uids.len());
            return Ok((uids, remaining));
        }
        Err(err) if exists > 1000 => {
            // Never fall back to `UID SEARCH ALL` on large mailboxes; surface the real error.
            return Err(format!("FETCH {start_seq}:{exists} (UID) failed: {err}"));
        }
        _ => {}
    }
    // Fallback for tiny mailboxes / test mocks that only answer `UID SEARCH ALL`.
    let all_uids = client.uid_search("ALL")?;
    let remaining = all_uids.len().saturating_sub(batch_cap);
    let window: Vec<u32> = all_uids.into_iter().rev().take(batch_cap).collect();
    Ok((window, remaining))
}

/// Finds up to `page_size` UIDs strictly `< min_uid` using bounded sequence-number range
/// `FETCH` probes (never dumping all historical UIDs via `UID SEARCH ALL` on large mailboxes).
fn fetch_older_uids_safe(
    client: &mut ImapClient,
    exists: u32,
    min_uid: u32,
    page_size: usize,
) -> Result<Vec<u32>, String> {
    if exists == 0 || min_uid <= 1 {
        return Ok(Vec::new());
    }
    let want = page_size.clamp(1, 200);
    if min_uid == u32::MAX {
        return fetch_latest_window_uids_safe(client, exists, want).map(|(u, _)| u);
    }

    // Binary search the highest sequence number whose UID is `< min_uid` (at most ~17 tiny 1-UID fetches).
    let mut lo: u32 = 1;
    let mut hi: u32 = exists;
    let mut best_seq: u32 = 0;
    let mut seq_fetch_supported = false;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        match client.fetch_seq_range_uids(mid, mid) {
            Ok(v) if !v.is_empty() => {
                seq_fetch_supported = true;
                let mid_uid = v[0];
                if mid_uid < min_uid {
                    best_seq = mid;
                    lo = mid.saturating_add(1);
                } else if mid == 1 {
                    break;
                } else {
                    hi = mid - 1;
                }
            }
            _ => {
                seq_fetch_supported = false;
                break;
            }
        }
    }
    if seq_fetch_supported {
        if best_seq == 0 {
            return Ok(Vec::new());
        }
        let start_seq = best_seq
            .saturating_sub(want as u32)
            .saturating_add(1)
            .max(1);
        let mut uids = client.fetch_seq_range_uids(start_seq, best_seq)?;
        uids.retain(|&u| u < min_uid);
        uids.reverse();
        uids.truncate(want);
        return Ok(uids);
    }

    // Fallback for servers/mocks that only implement `UID SEARCH ALL`.
    let all_uids = client.uid_search("ALL")?;
    Ok(all_uids
        .into_iter()
        .filter(|&u| u < min_uid)
        .rev()
        .take(want)
        .collect())
}

#[allow(clippy::too_many_arguments)]
fn sync_account_window_inner(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    window_size: usize,
    timeout: Duration,
    now_ms: i64,
) -> Result<WindowSyncReport, String> {
    let (mut client, endpoint, provider_id) =
        connect_authenticated_imap(db, connector, oauth_key, account_id, now_ms, timeout)?;

    let mut report = WindowSyncReport::default();
    let is_gmail = provider_id.eq_ignore_ascii_case("gmail")
        || client.capabilities.iter().any(|c| c == "X-GM-EXT-1");

    let op_res: Result<(), String> = (|| {
    let remote_folders = client.list_folders()?;
    let mut synced_folders = Vec::new();
    for rf in remote_folders {
        if !rf.selectable {
            continue;
        }
        let folder_id = folder_id_for(account_id, &rf);
        let existing = db.get_folder(&folder_id)?;
        let folder_rec = FolderRecord {
            id: folder_id.clone(),
            account_id: account_id.to_owned(),
            remote_name: rf.raw_name.clone(),
            label: rf.display_name.clone(),
            kind: rf.kind,
            uid_validity: existing.as_ref().map(|f| f.uid_validity).unwrap_or(0),
            uid_next: existing.as_ref().map(|f| f.uid_next).unwrap_or(1),
            highest_modseq: existing.as_ref().map(|f| f.highest_modseq).unwrap_or(0),
            unread_count: existing.as_ref().map(|f| f.unread_count).unwrap_or(0),
            total_count: existing.as_ref().map(|f| f.total_count).unwrap_or(0),
        };
        db.upsert_folder(&folder_rec)?;
        synced_folders.push(folder_rec);
        report.folders_synced += 1;
    }

    // Prioritize Inbox first, keeping sync window responsive.
    synced_folders.sort_by_key(|f| match f.kind {
        FolderKind::Inbox => 0,
        FolderKind::Sent => 1,
        FolderKind::Drafts => 2,
        _ => 3,
    });

    // Replay queued offline mutations idempotently BEFORE fetching metadata
    // so local moves/flags never temporarily snap back during sync.
    let pending = db.list_pending_actions()?;
    for act in pending {
        if act.account_id != account_id {
            continue;
        }
        let fail_id = format!("fail-pa-{}", act.id);
        if db
            .is_sync_failure_backed_off(&fail_id, now_ms, 10)
            .unwrap_or(false)
        {
            continue;
        }
        match replay_pending_action(db, &mut client, &act) {
            Ok(()) => {
                db.complete_pending_action(&act.id)?;
                let _ = db.clear_sync_failure(&fail_id);
                report.pending_replayed += 1;
            }
            Err(err) => {
                db.record_pending_action_attempt(&act.id)?;
                let next_retry = now_ms + 30_000 * i64::from(act.attempts + 1);
                db.upsert_sync_failure(&SyncFailureRecord {
                    id: fail_id,
                    account_id: account_id.to_owned(),
                    folder_id: "pending".to_owned(),
                    uid: None,
                    error_kind: "pending_action_replay".to_owned(),
                    attempts: act.attempts + 1,
                    next_retry_at_ms: next_retry,
                    last_error: err,
                })?;
            }
        }
    }

    let batch_cap = window_size.clamp(1, 500);
    for folder in &synced_folders {
        if folder.kind != FolderKind::Inbox
            && synced_folders.len() > 2
            && folder.kind != FolderKind::Sent
        {
            continue;
        }
        let sel = match client.select_folder(&folder.remote_name) {
            Ok(s) => s,
            Err(err) if folder.kind != FolderKind::Inbox => {
                // Secondary folder (e.g. Sent) SELECT failure must not abort INBOX sync
                // or falsely mark the whole account Offline.
                let _ = err;
                continue;
            }
            Err(err) => return Err(err),
        };
        if folder.uid_validity != 0 && sel.uid_validity != 0 && sel.uid_validity != folder.uid_validity
        {
            let _ = db.invalidate_folder_uids(&folder.id, sel.uid_validity)?;
            report.uidvalidity_resets += 1;
        }
        let mut updated_folder = folder.clone();
        updated_folder.uid_validity = sel.uid_validity;
        updated_folder.uid_next = sel.uid_next;
        updated_folder.highest_modseq = sel.highest_modseq;
        db.upsert_folder(&updated_folder)?;

        let (window_uids, rem) = fetch_latest_window_uids_safe(&mut client, sel.exists, batch_cap)?;
        report.backfill_remaining += rem;
        let start_seq = sel
            .exists
            .saturating_sub(batch_cap as u32)
            .saturating_add(1)
            .max(1);
        let mut auth_flags: std::collections::HashMap<u32, (bool, bool)> =
            std::collections::HashMap::new();
        let missing_uids = if sel.exists > 0 {
            if let Ok(seq_uid_flags) = client.fetch_seq_range_uid_flags(start_seq, sel.exists) {
                let mut pairs = Vec::with_capacity(seq_uid_flags.len());
                for (_, uid, seen, flagged, has_flags) in seq_uid_flags {
                    if has_flags {
                        auth_flags.insert(uid, (seen, flagged));
                        pairs.push((uid, seen, flagged));
                    }
                }
                if !pairs.is_empty() {
                    let rec = db.filter_missing_and_reconcile_flags(&folder.id, &pairs)?;
                    rec.missing_uids
                } else {
                    let mut m = Vec::new();
                    for uid in window_uids {
                        if db.find_message_by_folder_uid(&folder.id, uid)?.is_none() {
                            m.push(uid);
                        }
                    }
                    m
                }
            } else {
                let mut m = Vec::new();
                for uid in window_uids {
                    if db.find_message_by_folder_uid(&folder.id, uid)?.is_none() {
                        m.push(uid);
                    }
                }
                m
            }
        } else {
            Vec::new()
        };

        for chunk in missing_uids.chunks(25) {
            let fetched = client.fetch_uid_metadata_batch(chunk, is_gmail)?;
            for mut meta in fetched {
                if !meta.has_flags {
                    if let Some(&(seen, flagged)) = auth_flags.get(&meta.uid) {
                        meta.seen = seen;
                        meta.flagged = flagged;
                        meta.has_flags = true;
                    }
                }
                let dedup = persist_fetched_metadata(
                    db,
                    account_id,
                    &folder.id,
                    &provider_id,
                    &meta,
                    now_ms,
                )?;
                if dedup {
                    report.deduplicated_gm_msgid += 1;
                }
                report.metadata_upserted += 1;
            }
        }
        db.recompute_folder_counts(&folder.id)?;
    }
    Ok(())
    })();

    let bytes_sent = client.bytes_sent;
    client.logout();
    match op_res {
        Ok(()) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("IMAP windowed sync ({} metadata)", report.metadata_upserted),
                bytes_sent,
                allowed: true,
            })?;
            db.update_account_sync_state(account_id, AccountSyncState::Synced)?;
            Ok(report)
        }
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!(
                    "IMAP windowed sync failed ({} metadata): {err}",
                    report.metadata_upserted
                ),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}

/// On-demand windowed metadata sync for a single mailbox folder (e.g. `Archive`, `Drafts`,
/// `Trash`, `Spam`, or a remote custom IMAP folder).
/// Gracefully skips local-only custom folders that do not exist on the remote server without
/// flipping the account into an error state.
#[allow(clippy::too_many_arguments)]
pub fn sync_single_folder_window(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    folder_id: &str,
    window_size: usize,
    timeout: Duration,
    now_ms: i64,
) -> Result<WindowSyncReport, String> {
    let folder = db
        .get_folder(folder_id)?
        .ok_or_else(|| format!("folder `{folder_id}` not found"))?;
    if folder.remote_name.trim().is_empty() || folder.remote_name.starts_with("local:") {
        return Ok(WindowSyncReport::default());
    }

    let (mut client, endpoint, provider_id) =
        connect_authenticated_imap(db, connector, oauth_key, account_id, now_ms, timeout)?;
    let is_gmail = provider_id.eq_ignore_ascii_case("gmail")
        || client.capabilities.iter().any(|c| c == "X-GM-EXT-1");

    let mut report = WindowSyncReport::default();
    let op_res: Result<bool, String> = (|| {
        let sel = match client.select_folder(&folder.remote_name) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        if folder.uid_validity != 0
            && sel.uid_validity != 0
            && sel.uid_validity != folder.uid_validity
        {
            let _ = db.invalidate_folder_uids(&folder.id, sel.uid_validity)?;
            report.uidvalidity_resets += 1;
        }
        let mut updated_folder = folder.clone();
        updated_folder.uid_validity = sel.uid_validity;
        updated_folder.uid_next = sel.uid_next;
        updated_folder.highest_modseq = sel.highest_modseq;
        db.upsert_folder(&updated_folder)?;

        let batch_cap = window_size.clamp(1, 500);
        let (window_uids, rem) = fetch_latest_window_uids_safe(&mut client, sel.exists, batch_cap)?;
        report.backfill_remaining += rem;
        let mut missing_uids = Vec::new();
        for uid in window_uids {
            if db.find_message_by_folder_uid(&folder.id, uid)?.is_none() {
                missing_uids.push(uid);
            }
        }

        for chunk in missing_uids.chunks(25) {
            let fetched = client.fetch_uid_metadata_batch(chunk, is_gmail)?;
            for meta in fetched {
                let dedup = persist_fetched_metadata(
                    db,
                    account_id,
                    &folder.id,
                    &provider_id,
                    &meta,
                    now_ms,
                )?;
                if dedup {
                    report.deduplicated_gm_msgid += 1;
                }
                report.metadata_upserted += 1;
            }
        }
        db.recompute_folder_counts(&folder.id)?;
        report.folders_synced = 1;
        Ok(true)
    })();

    let bytes_sent = client.bytes_sent;
    client.logout();
    match op_res {
        Ok(selected) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: if selected {
                    format!(
                        "IMAP single-folder sync `{}` ({} metadata)",
                        folder.remote_name, report.metadata_upserted
                    )
                } else {
                    format!(
                        "IMAP single-folder sync `{}` (folder unavailable/skipped)",
                        folder.remote_name
                    )
                },
                bytes_sent,
                allowed: selected,
            })?;
            Ok(report)
        }
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!(
                    "IMAP single-folder sync `{}` failed: {err}",
                    folder.remote_name
                ),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}

/// Fetches older historical metadata strictly below the minimum already-cached UID.
#[allow(clippy::too_many_arguments)]
pub fn backfill_older_window(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    folder_id: &str,
    page_size: usize,
    timeout: Duration,
    now_ms: i64,
) -> Result<usize, String> {
    let folder = db
        .get_folder(folder_id)?
        .ok_or_else(|| format!("folder `{folder_id}` not found"))?;
    let min_uid = db.min_folder_uid(folder_id)?.unwrap_or(u32::MAX);

    let (mut client, endpoint, provider_id) =
        connect_authenticated_imap(db, connector, oauth_key, account_id, now_ms, timeout)?;
    let is_gmail = provider_id.eq_ignore_ascii_case("gmail")
        || client.capabilities.iter().any(|c| c == "X-GM-EXT-1");
    let mut count = 0usize;
    let op_res: Result<(), String> = (|| {
        let sel = client.select_folder(&folder.remote_name)?;
        let older_uids = fetch_older_uids_safe(
            &mut client,
            sel.exists,
            min_uid,
            page_size.clamp(1, 200),
        )?;

        for chunk in older_uids.chunks(50) {
            let metas = client.fetch_uid_metadata_batch(chunk, is_gmail)?;
            for meta in metas {
                let _ =
                    persist_fetched_metadata(db, account_id, folder_id, &provider_id, &meta, now_ms)?;
                count += 1;
            }
        }
        db.recompute_folder_counts(folder_id)?;
        Ok(())
    })();
    let bytes_sent = client.bytes_sent;
    client.logout();
    match op_res {
        Ok(()) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("IMAP historical backfill ({count} older headers)"),
                bytes_sent,
                allowed: true,
            })?;
            Ok(count)
        }
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("IMAP historical backfill failed ({count} headers): {err}"),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}

/// Downloads a single message's raw RFC5322 bytes on demand into the AEAD BlobStore.
#[allow(clippy::too_many_arguments)]
pub fn fetch_message_raw_on_demand(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    message_id: &str,
    timeout: Duration,
    now_ms: i64,
) -> Result<String, String> {
    let msg = db
        .get_message_by_id(message_id)?
        .filter(|m| m.account_id == account_id)
        .ok_or_else(|| format!("message `{message_id}` not found"))?;
    if let Some(existing_uuid) = msg.raw_blob_uuid {
        return Ok(existing_uuid);
    }
    let uid = msg
        .uid
        .ok_or_else(|| "cannot fetch raw EML without server UID".to_owned())?;
    let folder = db
        .get_folder(&msg.folder_id)?
        .ok_or_else(|| format!("folder `{}` missing", msg.folder_id))?;

    let (mut client, endpoint, _) =
        connect_authenticated_imap(db, connector, oauth_key, account_id, now_ms, timeout)?;
    let op_res: Result<String, String> = (|| {
        let _ = client.select_folder(&folder.remote_name)?;
        let raw_bytes = client.fetch_uid_raw_eml(uid)?;
        let receipt = blobs.put_blob(account_id, BlobKind::RawMessage, &raw_bytes)?;
        db.update_message_raw_blob(message_id, &receipt.uuid, None)?;
        Ok(receipt.uuid)
    })();

    let bytes_sent = client.bytes_sent;
    client.logout();
    match op_res {
        Ok(uuid) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("On-demand BODY.PEEK[] fetch for UID {uid}"),
                bytes_sent,
                allowed: true,
            })?;
            Ok(uuid)
        }
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("On-demand BODY.PEEK[] fetch failed for UID {uid}: {err}"),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}

/// Executes an explicit user-triggered server-side `UID SEARCH` and logs egress.
#[allow(clippy::too_many_arguments)]
pub fn manual_server_imap_search(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    folder_id: &str,
    query: &str,
    timeout: Duration,
    now_ms: i64,
) -> Result<Vec<u32>, String> {
    let clean = query.replace(['\r', '\n', '\0', '"'], " ").trim().to_owned();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let folder = db
        .get_folder(folder_id)?
        .ok_or_else(|| format!("folder `{folder_id}` not found"))?;
    let (mut client, endpoint, _) =
        connect_authenticated_imap(db, connector, oauth_key, account_id, now_ms, timeout)?;
    let op_res: Result<Vec<u32>, String> = (|| {
        let _ = client.select_folder(&folder.remote_name)?;
        let criteria = format!("OR SUBJECT \"{clean}\" BODY \"{clean}\"");
        client.uid_search(&criteria)
    })();
    let bytes_sent = client.bytes_sent;
    client.logout();
    match op_res {
        Ok(uids) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("Manual IMAP SEARCH query ({} hits)", uids.len()),
                bytes_sent,
                allowed: true,
            })?;
            Ok(uids)
        }
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("Manual IMAP SEARCH query failed: {err}"),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}

/// Runs a single bounded IMAP `IDLE` watch cycle on `INBOX` when opt-in auto-sync is enabled.
#[allow(clippy::too_many_arguments)]
pub fn watch_inbox_idle_once(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    account_id: &str,
    idle_timeout: Duration,
    io_timeout: Duration,
    now_ms: i64,
) -> Result<IdleWatchOutcome, String> {
    let (mut client, endpoint, _) =
        connect_authenticated_imap(db, connector, oauth_key, account_id, now_ms, io_timeout)?;
    let supports_idle = client
        .capabilities
        .iter()
        .any(|c| c.eq_ignore_ascii_case("IDLE"));
    if !supports_idle {
        let bytes_sent = client.bytes_sent;
        client.logout();
        let _ = db.record_ledger_entry(&OutboundLedgerEntry {
            id: 0,
            timestamp_ms: now_ms,
            category: EgressCategory::MailTransport,
            target_host: endpoint.imap_host,
            reason: "IMAP IDLE probe (server lacks IDLE capability)".to_owned(),
            bytes_sent,
            allowed: true,
        });
        return Ok(IdleWatchOutcome::IdleNotSupported);
    }

    let op_res: Result<bool, String> = (|| {
        let _ = client.select_folder("INBOX")?;
        client.idle_once(idle_timeout)
    })();
    let bytes_sent = client.bytes_sent;
    client.logout();
    match op_res {
        Ok(saw_exists) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: if saw_exists {
                    "IMAP IDLE push (new mail EXISTS)".to_owned()
                } else {
                    "IMAP IDLE keepalive window".to_owned()
                },
                bytes_sent,
                allowed: true,
            })?;
            let _ = db.update_account_sync_state(account_id, AccountSyncState::Synced);
            Ok(if saw_exists {
                IdleWatchOutcome::NewMailDetected
            } else {
                IdleWatchOutcome::TimedOut
            })
        }
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("IMAP IDLE watch failed: {err}"),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}

fn persist_fetched_metadata(
    db: &MailDatabase,
    account_id: &str,
    folder_id: &str,
    provider_id: &str,
    meta: &ImapFetchedMetadata,
    now_ms: i64,
) -> Result<bool, String> {
    let mut existing_blob: Option<String> = None;
    let mut dedup = false;
    if let Some(gm_id) = meta.gm_msgid {
        if let Some(other) = db.find_message_by_gm_msgid(account_id, gm_id)? {
            existing_blob = other.raw_blob_uuid;
            dedup = true;
        }
    }
    let write = build_synced_write_from_meta(
        db,
        account_id,
        folder_id,
        provider_id,
        meta,
        existing_blob,
        now_ms,
    )?;
    db.ingest_synced_metadata_batch(folder_id, &[write], None, true, now_ms)?;
    Ok(dedup)
}

pub(crate) fn build_synced_write_from_meta(
    db: &MailDatabase,
    account_id: &str,
    folder_id: &str,
    provider_id: &str,
    meta: &ImapFetchedMetadata,
    existing_blob: Option<String>,
    now_ms: i64,
) -> Result<mail_storage::db::SyncedMessageWrite, String> {
    let sender_domain = meta
        .sender_address
        .rsplit_once('@')
        .map(|(_, d)| d.trim().to_owned());
    let verdict = evaluate_auth_results_for_sender(
        provider_id,
        &meta.auth_results_headers,
        sender_domain.as_deref(),
    );
    let (spf_pass, dkim_pass, dmarc_pass, phishing_warning) = match verdict {
        AuthResultsVerdict::Verified {
            spf_pass,
            dkim_pass,
            dmarc_pass,
            ..
        } => (spf_pass, dkim_pass, dmarc_pass, false),
        AuthResultsVerdict::FailedDmarc {
            spf_pass,
            dkim_pass,
            ..
        } => (spf_pass, dkim_pass, false, true),
        AuthResultsVerdict::UnverifiedServer { .. } => (false, false, false, false),
    };

    let msg_id = format!("{folder_id}-uid-{}", meta.uid);
    let thread_id = db.resolve_thread_id(
        account_id,
        meta.gm_thrid,
        meta.message_id.as_deref(),
        meta.in_reply_to.as_deref(),
        meta.references_header.as_deref(),
        &msg_id,
    )?;
    let mime_json = serde_json::to_string(&meta.mime_plan).ok();
    let date_ms = if meta.date_epoch_ms == 0 {
        now_ms
    } else {
        meta.date_epoch_ms
    };
    let preview = format!("{} · {} parts", meta.sender_address, meta.mime_plan.parts.len());

    let msg = MessageRecord {
        id: msg_id.clone(),
        account_id: account_id.to_owned(),
        folder_id: folder_id.to_owned(),
        uid: Some(meta.uid),
        gm_msgid: meta.gm_msgid,
        gm_thrid: meta.gm_thrid,
        message_id: meta.message_id.clone(),
        in_reply_to: meta.in_reply_to.clone(),
        references_header: meta.references_header.clone(),
        thread_id,
        subject: meta.subject.clone(),
        sender_name: meta.sender_name.clone(),
        sender_address: meta.sender_address.clone(),
        recipients_json: serde_json::to_string(&meta.recipients).unwrap_or_else(|_| "[]".to_owned()),
        date_epoch_ms: date_ms,
        time_label: "Synced".to_owned(),
        date_group: "Mailbox".to_owned(),
        preview: preview.clone(),
        tags_json: "[]".to_owned(),
        spf_pass,
        dkim_pass,
        dmarc_pass,
        unread: !meta.seen,
        starred: meta.flagged,
        has_attachments: meta.has_attachments,
        phishing_warning,
        scan_state: meta
            .has_attachments
            .then_some(mail_core::ScanState::Unscanned),
        mime_plan_version: meta.mime_plan.version,
        mime_plan_json: mime_json,
        raw_blob_uuid: existing_blob,
        reparse_version: 1,
    };

    let mut attachments = Vec::new();
    if meta.has_attachments {
        for p in &meta.mime_plan.parts {
            if p.is_attachment {
                attachments.push(AttachmentRecord {
                    id: format!("{msg_id}-{}", p.part_id),
                    message_id: msg_id.clone(),
                    part_id: p.part_id.clone(),
                    filename: p
                        .filename
                        .clone()
                        .unwrap_or_else(|| format!("part-{}.bin", p.part_id)),
                    mime_type: p.content_type.clone(),
                    size_bytes: p.size_bytes,
                    has_bidi_override: false,
                    scan_state: mail_core::ScanState::Unscanned,
                    blob_uuid: None,
                    sha256_hex: None,
                    quarantined: false,
                    scan_engine: None,
                    scan_signature_version: None,
                    scan_threat_name: None,
                    scan_detail: None,
                    scanned_at_ms: None,
                });
            }
        }
    }

    Ok(mail_storage::db::SyncedMessageWrite {
        msg,
        preview_body: preview,
        attachments,
    })
}

fn replay_pending_action(
    db: &MailDatabase,
    client: &mut ImapClient,
    act: &PendingAction,
) -> Result<(), String> {
    let Some(msg) = db
        .get_message_by_id(&act.message_id)?
        .filter(|m| m.account_id == act.account_id)
    else {
        return Ok(());
    };
    #[derive(serde::Deserialize, Default)]
    struct ActionReplayPayload {
        #[serde(default)]
        source_remote_name: Option<String>,
        #[serde(default)]
        source_uid: Option<u32>,
        #[serde(default)]
        dest_remote_name: Option<String>,
        #[serde(default)]
        starred: Option<bool>,
    }
    let payload: ActionReplayPayload =
        serde_json::from_str(&act.payload_json).unwrap_or_default();

    let is_move_or_del = matches!(
        act.kind,
        PendingActionKind::MoveFolder | PendingActionKind::DeleteMessage
    );
    let uid = if is_move_or_del {
        payload.source_uid.or(msg.uid)
    } else {
        msg.uid
    }
    .ok_or_else(|| "cannot replay pending_action without server UID".to_owned())?;

    let select_remote = if is_move_or_del {
        if let Some(src) = payload.source_remote_name.filter(|s| !s.is_empty()) {
            src
        } else {
            db.get_folder(&msg.folder_id)?
                .ok_or_else(|| format!("folder `{}` not found", msg.folder_id))?
                .remote_name
        }
    } else {
        db.get_folder(&msg.folder_id)?
            .ok_or_else(|| format!("folder `{}` not found", msg.folder_id))?
            .remote_name
    };
    let _ = client.select_folder(&select_remote)?;

    match act.kind {
        PendingActionKind::MarkRead => client.uid_store_flag(uid, true, "\\Seen"),
        PendingActionKind::MarkUnread => client.uid_store_flag(uid, false, "\\Seen"),
        PendingActionKind::SetStarred => {
            let add = payload
                .starred
                .unwrap_or_else(|| act.payload_json.contains("\"starred\":true"));
            client.uid_store_flag(uid, add, "\\Flagged")
        }
        PendingActionKind::MoveFolder => {
            let dest = payload
                .dest_remote_name
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "bad MoveFolder payload: missing dest_remote_name".to_owned())?;
            client.uid_move_to(uid, &dest)
        }
        PendingActionKind::DeleteMessage => client.uid_delete(uid),
        PendingActionKind::SendDraft => Ok(()),
    }
}

fn folder_id_for(account_id: &str, item: &ImapFolderListItem) -> String {
    if item.kind == FolderKind::Inbox && item.display_name.eq_ignore_ascii_case("INBOX") {
        return format!("{account_id}:inbox");
    }
    let slug: String = item
        .display_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .take(16)
        .collect();
    let digest = <sha2::Sha256 as sha2::Digest>::digest(item.raw_name.as_bytes());
    let hex_tail = format!("{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3]);
    if slug.is_empty() {
        format!("{account_id}:f-{hex_tail}")
    } else {
        format!("{account_id}:{slug}-{hex_tail}")
    }
}
