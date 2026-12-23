//! Cross-account incremental sync coordinator unifying IMAP4rev1 and JMAP with per-account backoff.

use crate::jmap::{
    JmapAuth, discover_jmap_session, replay_jmap_pending_actions, sync_jmap_account_incremental,
};
use crate::sync_engine::sync_account_window;
use crate::tls::StrictTlsConnector;
use mail_core::domain::{AccountProtocol, JmapEndpointRecord, SyncCursorRecord};
use mail_storage::blob_store::EncryptedBlobStore;
use mail_storage::credentials::StoredAccountSecret;
use mail_storage::crypto::SecretKey;
use mail_storage::db::MailDatabase;
use std::collections::HashSet;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSyncStatus {
    pub account_id: String,
    pub protocol: AccountProtocol,
    pub synced: bool,
    pub skipped_backoff: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiAccountSyncSummary {
    pub accounts_checked: usize,
    pub synced_ok: usize,
    pub skipped_backoff: usize,
    pub failed: usize,
    pub statuses: Vec<AccountSyncStatus>,
}

fn compute_backoff_until(now_ms: i64, consecutive_failures: u32) -> i64 {
    let shift = consecutive_failures.saturating_sub(1).min(6);
    let secs = (30u64 << shift).min(1800);
    now_ms + (secs as i64) * 1000
}

pub fn jmap_auth_for_account(
    db: &MailDatabase,
    oauth_key: &SecretKey,
    account_id: &str,
    fallback_user: &str,
) -> Result<JmapAuth, String> {
    let sec = db
        .load_account_secret(oauth_key, account_id)?
        .ok_or_else(|| format!("missing credentials for JMAP account `{account_id}`"))?;
    match &sec {
        StoredAccountSecret::AppPassword { username, password } => Ok(JmapAuth::Basic {
            username: if username.is_empty() {
                fallback_user.to_owned()
            } else {
                username.clone()
            },
            password: Zeroizing::new(password.clone()),
        }),
        StoredAccountSecret::OAuth2 { access_token, .. } => {
            Ok(JmapAuth::Bearer(Zeroizing::new(access_token.clone())))
        }
    }
}

/// Ensures JMAP Session URL capabilities (`api_url`, `download_url`, `upload_url`, `primary_account_id`)
/// are populated and persisted in `jmap_endpoints`.
pub fn ensure_jmap_session_discovered(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    ep: &JmapEndpointRecord,
    timeout: Duration,
    now_ms: i64,
) -> Result<(JmapEndpointRecord, JmapAuth), String> {
    let auth = jmap_auth_for_account(db, oauth_key, &ep.account_id, &ep.username)?;
    let mut resolved = ep.clone();
    if resolved.api_url.trim().is_empty()
        || resolved.primary_account_id.trim().is_empty()
        || resolved.upload_url.trim().is_empty()
    {
        let info =
            discover_jmap_session(db, connector, &resolved.session_url, &auth, timeout, now_ms)?;
        resolved.api_url = info.api_url;
        resolved.download_url = info.download_url;
        resolved.upload_url = info.upload_url;
        resolved.primary_account_id = info.primary_account_id;
        resolved.updated_at_ms = now_ms;
        let _ = db.upsert_jmap_endpoint(&resolved);
    }
    Ok((resolved, auth))
}

/// Discovers the JMAP Session URI on first sync (if needed), replays queued local
/// `pending_actions` via `Email/set`, and runs incremental `Email/changes` sync.
#[allow(clippy::too_many_arguments)]
pub fn sync_jmap_endpoint_incremental(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    ep: &JmapEndpointRecord,
    cursor_opt: Option<&SyncCursorRecord>,
    window_limit: usize,
    timeout: Duration,
    now_ms: i64,
) -> Result<crate::jmap::JmapSyncReport, String> {
    let (resolved, auth) =
        ensure_jmap_session_discovered(db, connector, oauth_key, ep, timeout, now_ms)?;
    let _ = replay_jmap_pending_actions(db, connector, &resolved, &auth, timeout, now_ms);
    sync_jmap_account_incremental(
        db,
        blobs,
        connector,
        &resolved,
        &auth,
        cursor_opt,
        window_limit,
        timeout,
        now_ms,
    )
}

/// Synchronizes all configured JMAP and IMAP4rev1 accounts incrementally, skipping any
/// account currently within its exponential backoff window so failing accounts never block healthy ones.
pub fn sync_all_configured_accounts_incremental(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    now_ms: i64,
    timeout: Duration,
) -> MultiAccountSyncSummary {
    sync_all_configured_accounts_incremental_guarded(
        db,
        blobs,
        connector,
        oauth_key,
        now_ms,
        timeout,
        |_| Some(()),
    )
}

/// Synchronizes all configured accounts incrementally while acquiring a per-account
/// concurrency guard so concurrent manual/IDLE syncs never double-replay pending actions
/// or burn `sync_failures` retry attempts.
#[allow(clippy::too_many_arguments)]
pub fn sync_all_configured_accounts_incremental_guarded<G, F>(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    now_ms: i64,
    timeout: Duration,
    mut try_acquire_account: F,
) -> MultiAccountSyncSummary
where
    F: FnMut(&str) -> Option<G>,
{
    let mut summary = MultiAccountSyncSummary::default();
    let jmap_eps = db.list_jmap_endpoints().unwrap_or_default();
    let imap_ids = db.list_configured_endpoint_account_ids().unwrap_or_default();
    let mut seen_jmap = HashSet::new();

    for ep in jmap_eps {
        seen_jmap.insert(ep.account_id.clone());
        summary.accounts_checked += 1;
        let existing_cur = db.get_sync_cursor(&ep.account_id).ok().flatten();
        if let Some(ref cur) = existing_cur {
            if cur.backoff_until_ms > now_ms {
                summary.skipped_backoff += 1;
                summary.statuses.push(AccountSyncStatus {
                    account_id: ep.account_id,
                    protocol: AccountProtocol::Jmap,
                    synced: false,
                    skipped_backoff: true,
                    detail: format!(
                        "Skipped during backoff ({} consecutive failure(s))",
                        cur.consecutive_failures
                    ),
                });
                continue;
            }
        }
        let Some(_sync_guard) = try_acquire_account(&ep.account_id) else {
            summary.statuses.push(AccountSyncStatus {
                account_id: ep.account_id,
                protocol: AccountProtocol::Jmap,
                synced: false,
                skipped_backoff: false,
                detail: "Sync already in progress (skipped duplicate replay)".to_owned(),
            });
            continue;
        };
        let res = sync_jmap_endpoint_incremental(
            db,
            blobs,
            connector,
            oauth_key,
            &ep,
            existing_cur.as_ref(),
            200,
            timeout,
            now_ms,
        );
        match res {
            Ok(rep) => {
                let _ = db.upsert_sync_cursor(&SyncCursorRecord {
                    account_id: ep.account_id.clone(),
                    protocol: AccountProtocol::Jmap,
                    mailbox_state: rep.next_mailbox_state,
                    email_state: rep.next_email_state,
                    last_sync_ms: now_ms,
                    consecutive_failures: 0,
                    backoff_until_ms: 0,
                    last_error: None,
                });
                summary.synced_ok += 1;
                summary.statuses.push(AccountSyncStatus {
                    account_id: ep.account_id,
                    protocol: AccountProtocol::Jmap,
                    synced: true,
                    skipped_backoff: false,
                    detail: format!(
                        "JMAP synced {} folder(s), {} msg(s)",
                        rep.folders_synced, rep.messages_upserted
                    ),
                });
            }
            Err(err) => {
                let fails = existing_cur.as_ref().map_or(0, |c| c.consecutive_failures) + 1;
                let _ = db.upsert_sync_cursor(&SyncCursorRecord {
                    account_id: ep.account_id.clone(),
                    protocol: AccountProtocol::Jmap,
                    mailbox_state: existing_cur.as_ref().and_then(|c| c.mailbox_state.clone()),
                    email_state: existing_cur.as_ref().and_then(|c| c.email_state.clone()),
                    last_sync_ms: now_ms,
                    consecutive_failures: fails,
                    backoff_until_ms: compute_backoff_until(now_ms, fails),
                    last_error: Some(err.clone()),
                });
                summary.failed += 1;
                summary.statuses.push(AccountSyncStatus {
                    account_id: ep.account_id,
                    protocol: AccountProtocol::Jmap,
                    synced: false,
                    skipped_backoff: false,
                    detail: format!("JMAP failed: {err}"),
                });
            }
        }
    }

    for acct_id in imap_ids {
        if seen_jmap.contains(&acct_id) {
            continue;
        }
        summary.accounts_checked += 1;
        let existing_cur = db.get_sync_cursor(&acct_id).ok().flatten();
        if let Some(ref cur) = existing_cur {
            if cur.backoff_until_ms > now_ms {
                summary.skipped_backoff += 1;
                summary.statuses.push(AccountSyncStatus {
                    account_id: acct_id,
                    protocol: AccountProtocol::ImapSmtp,
                    synced: false,
                    skipped_backoff: true,
                    detail: format!(
                        "Skipped during backoff ({} consecutive failure(s))",
                        cur.consecutive_failures
                    ),
                });
                continue;
            }
        }
        let Some(_sync_guard) = try_acquire_account(&acct_id) else {
            summary.statuses.push(AccountSyncStatus {
                account_id: acct_id,
                protocol: AccountProtocol::ImapSmtp,
                synced: false,
                skipped_backoff: false,
                detail: "Sync already in progress (skipped duplicate replay)".to_owned(),
            });
            continue;
        };
        match sync_account_window(db, connector, oauth_key, &acct_id, 200, timeout, now_ms) {
            Ok(rep) => {
                let _ = db.upsert_sync_cursor(&SyncCursorRecord {
                    account_id: acct_id.clone(),
                    protocol: AccountProtocol::ImapSmtp,
                    mailbox_state: None,
                    email_state: None,
                    last_sync_ms: now_ms,
                    consecutive_failures: 0,
                    backoff_until_ms: 0,
                    last_error: None,
                });
                summary.synced_ok += 1;
                summary.statuses.push(AccountSyncStatus {
                    account_id: acct_id,
                    protocol: AccountProtocol::ImapSmtp,
                    synced: true,
                    skipped_backoff: false,
                    detail: format!(
                        "IMAP synced {} folder(s), {} msg(s)",
                        rep.folders_synced, rep.metadata_upserted
                    ),
                });
            }
            Err(err) => {
                let fails = existing_cur.as_ref().map_or(0, |c| c.consecutive_failures) + 1;
                let _ = db.upsert_sync_cursor(&SyncCursorRecord {
                    account_id: acct_id.clone(),
                    protocol: AccountProtocol::ImapSmtp,
                    mailbox_state: None,
                    email_state: None,
                    last_sync_ms: now_ms,
                    consecutive_failures: fails,
                    backoff_until_ms: compute_backoff_until(now_ms, fails),
                    last_error: Some(err.clone()),
                });
                summary.failed += 1;
                summary.statuses.push(AccountSyncStatus {
                    account_id: acct_id,
                    protocol: AccountProtocol::ImapSmtp,
                    synced: false,
                    skipped_backoff: false,
                    detail: format!("IMAP failed: {err}"),
                });
            }
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::domain::{AccountRecord, JmapEndpointRecord};
    use mail_core::presentation::AccountSyncState;

    #[test]
    fn multi_sync_skips_accounts_in_backoff_window_without_network() {
        let dir = std::env::temp_dir().join(format!("tmail-multisync-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = MailDatabase::open_encrypted(&dir.join("mail.db"), &SecretKey::random().unwrap()).unwrap();
        let blobs = EncryptedBlobStore::new(&dir.join("blobs"), SecretKey::random().unwrap()).unwrap();
        let oauth_key = SecretKey::random().unwrap();
        let connector = StrictTlsConnector::new().unwrap();

        db.upsert_account(&AccountRecord {
            id: "acct-backoff".to_owned(),
            label: "Backoff".to_owned(),
            email: "u@jmap.invalid".to_owned(),
            provider_id: "jmap".to_owned(),
            color_index: 0,
            sync_state: AccountSyncState::Offline,
            sent_policy_override: None,
            created_at_ms: 1,
        })
        .unwrap();
        db.upsert_jmap_endpoint(&JmapEndpointRecord {
            account_id: "acct-backoff".to_owned(),
            session_url: "https://127.0.0.1:1/jmap".to_owned(),
            api_url: "https://127.0.0.1:1/api".to_owned(),
            download_url: "https://127.0.0.1:1/dl".to_owned(),
            upload_url: String::new(),
            primary_account_id: "u1".to_owned(),
            username: "u@jmap.invalid".to_owned(),
            updated_at_ms: 1,
        })
        .unwrap();

        let sum1 = sync_all_configured_accounts_incremental(
            &db,
            &blobs,
            &connector,
            &oauth_key,
            1_000_000,
            Duration::from_millis(200),
        );
        assert_eq!(sum1.accounts_checked, 1);
        assert_eq!(sum1.failed, 1);

        let sum2 = sync_all_configured_accounts_incremental(
            &db,
            &blobs,
            &connector,
            &oauth_key,
            1_005_000,
            Duration::from_millis(200),
        );
        assert_eq!(sum2.skipped_backoff, 1);
        assert_eq!(sum2.failed, 0);

        let sum_guarded = sync_all_configured_accounts_incremental_guarded(
            &db,
            &blobs,
            &connector,
            &oauth_key,
            1_000_000 + 60_000,
            Duration::from_millis(200),
            |_| Option::<()>::None,
        );
        assert_eq!(sum_guarded.accounts_checked, 1);
        assert_eq!(sum_guarded.synced_ok, 0);
        assert_eq!(sum_guarded.failed, 0);
        assert!(sum_guarded.statuses[0].detail.contains("already in progress"));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
