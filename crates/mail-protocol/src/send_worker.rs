//! Idempotent outbound send queue processor with 0-30s undo delay (default 5s),
//! SMTP Transmission -> SentNeedsAppend checkpoint (crash-safe no-resend),
//! and provider-aware Sent archival (`AutoArchivedByServer` vs `AppendToSent`).

use crate::jmap::submit_jmap_raw_email;
use crate::multi_sync::ensure_jmap_session_discovered;
use crate::outbound_builder::{OutboundBuildRequest, build_anonymous_outbound_eml};
use crate::smtp_wire::{SmtpAuthCredentials, SmtpClient, SmtpSendRequest};
use crate::sync_engine::{ActiveProtocolAuth, connect_authenticated_imap, resolve_account_auth};
use crate::tls::StrictTlsConnector;
use crate::{ProviderSentPolicy, default_sent_policy};
use mail_core::EgressCategory;
use mail_core::domain::{OutboundQueueRecord, OutboundSendStatus};
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::presentation::FolderKind;
use mail_storage::blob_store::{BlobKind, EncryptedBlobStore};
use mail_storage::crypto::SecretKey;
use mail_storage::db::MailDatabase;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SendProcessReport {
    pub smtp_sent: usize,
    pub imap_appended: usize,
    pub completed: usize,
    pub failed: usize,
}

/// Computes effective Sent folder archiving behavior honoring per-account overrides.
pub fn effective_sent_policy(
    provider_id: &str,
    sent_policy_override: Option<&str>,
) -> ProviderSentPolicy {
    match sent_policy_override {
        Some("AutoArchivedByServer") => ProviderSentPolicy::AutoArchivedByServer,
        Some("AppendToSent") => ProviderSentPolicy::AppendToSent,
        _ => default_sent_policy(provider_id),
    }
}

/// Enqueues an anonymized outbound email into encrypted `BlobStore` + SQLCipher `outbound_queue`.
pub fn queue_outbound_message(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    req: &OutboundBuildRequest<'_>,
    account_id: &str,
    idempotency_key: &str,
    undo_delay_secs: u64,
    now_ms: i64,
) -> Result<OutboundQueueRecord, String> {
    let built = build_anonymous_outbound_eml(req)?;
    enqueue_raw_outbound(
        db,
        blobs,
        account_id,
        req.from_email,
        req.to_emails,
        req.cc_emails,
        req.bcc_emails,
        req.subject,
        &built.raw_eml,
        &built.message_id,
        idempotency_key,
        undo_delay_secs,
        now_ms,
    )
}

/// Enqueues prebuilt RFC5322/PGP-MIME bytes into encrypted `BlobStore` + `outbound_queue`.
#[allow(clippy::too_many_arguments)]
pub fn queue_prebuilt_outbound_message(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    account_id: &str,
    from_address: &str,
    to_emails: &[String],
    cc_emails: &[String],
    bcc_emails: &[String],
    subject: &str,
    raw_eml: &[u8],
    idempotency_key: &str,
    undo_delay_secs: u64,
    now_ms: i64,
) -> Result<OutboundQueueRecord, String> {
    let domain = from_address
        .split('@')
        .nth(1)
        .filter(|d| !d.trim().is_empty())
        .unwrap_or("localhost.invalid");
    let smtp_message_id = format!("<pgp-{}-{}@{domain}>", Uuid::new_v4().simple(), now_ms);
    enqueue_raw_outbound(
        db,
        blobs,
        account_id,
        from_address,
        to_emails,
        cc_emails,
        bcc_emails,
        subject,
        raw_eml,
        &smtp_message_id,
        idempotency_key,
        undo_delay_secs,
        now_ms,
    )
}

#[allow(clippy::too_many_arguments)]
fn enqueue_raw_outbound(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    account_id: &str,
    from_address: &str,
    to_emails: &[String],
    cc_emails: &[String],
    bcc_emails: &[String],
    subject: &str,
    raw_eml: &[u8],
    smtp_message_id: &str,
    idempotency_key: &str,
    undo_delay_secs: u64,
    now_ms: i64,
) -> Result<OutboundQueueRecord, String> {
    let receipt = blobs.put_blob(account_id, BlobKind::RawMessage, raw_eml)?;
    let clamped_delay = undo_delay_secs.min(30);
    let status = if clamped_delay == 0 {
        OutboundSendStatus::Ready
    } else {
        OutboundSendStatus::DelayedUndo
    };
    let mut envelope_recipients: Vec<String> = Vec::new();
    for addr in to_emails
        .iter()
        .chain(cc_emails.iter())
        .chain(bcc_emails.iter())
    {
        let clean = addr.trim();
        if !clean.is_empty()
            && !envelope_recipients
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(clean))
        {
            envelope_recipients.push(clean.to_owned());
        }
    }
    let item = OutboundQueueRecord {
        id: format!("out-{}", Uuid::new_v4().simple()),
        account_id: account_id.to_owned(),
        idempotency_key: idempotency_key.to_owned(),
        from_address: from_address.to_owned(),
        recipients_json: serde_json::to_string(&envelope_recipients)
            .unwrap_or_else(|_| "[]".to_owned()),
        subject: subject.to_owned(),
        raw_blob_uuid: receipt.uuid,
        smtp_message_id: smtp_message_id.to_owned(),
        status,
        send_after_ms: now_ms + (clamped_delay as i64 * 1000),
        attempts: 0,
        last_error: None,
        created_at_ms: now_ms,
    };
    db.enqueue_outbound(&item)?;
    Ok(item)
}

/// Claims due items (`send_after_ms <= now_ms`) and executes SMTP / Sent APPEND transitions.
/// Items already in `SentNeedsAppend` NEVER re-send over SMTP on recovery.
pub fn process_due_outbound(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    now_ms: i64,
    timeout: Duration,
) -> Result<SendProcessReport, String> {
    let due = db.claim_due_outbound(now_ms)?;
    let accounts = db.list_accounts()?;
    let mut report = SendProcessReport::default();

    for item in due {
        let Some(acct) = accounts.iter().find(|a| a.id == item.account_id) else {
            db.transition_outbound_status(
                &item.id,
                OutboundSendStatus::Failed,
                item.attempts + 1,
                Some("account not found"),
            )?;
            report.failed += 1;
            continue;
        };

        let raw_eml = match blobs.get_blob(&item.account_id, BlobKind::RawMessage, &item.raw_blob_uuid, None) {
            Ok(bytes) => bytes,
            Err(err) => {
                db.transition_outbound_status(
                    &item.id,
                    OutboundSendStatus::Failed,
                    item.attempts + 1,
                    Some(&err),
                )?;
                report.failed += 1;
                continue;
            }
        };

        let sent_policy =
            effective_sent_policy(&acct.provider_id, acct.sent_policy_override.as_deref());

        if let Ok(Some(jmap_ep)) = db.get_jmap_endpoint(&item.account_id) {
            let recipients: Vec<String> = serde_json::from_str(&item.recipients_json)
                .map_err(|e| format!("decode recipients failed: {e}"))?;
            let jmap_res = ensure_jmap_session_discovered(
                db,
                connector,
                oauth_key,
                &jmap_ep,
                timeout,
                now_ms,
            )
            .and_then(|(resolved_ep, auth)| {
                submit_jmap_raw_email(
                    db,
                    connector,
                    &resolved_ep,
                    &auth,
                    &item.from_address,
                    &recipients,
                    &raw_eml,
                    timeout,
                    now_ms,
                )
            });
            match jmap_res {
                Ok(_) => {
                    db.transition_outbound_status(
                        &item.id,
                        OutboundSendStatus::Completed,
                        item.attempts + 1,
                        None,
                    )?;
                    report.completed += 1;
                }
                Err(err) => {
                    db.transition_outbound_status(
                        &item.id,
                        OutboundSendStatus::Ready,
                        item.attempts + 1,
                        Some(&err),
                    )?;
                    report.failed += 1;
                }
            }
            continue;
        }

        // Step A: SMTP transmission (only when NOT already SentNeedsAppend).
        if item.status != OutboundSendStatus::SentNeedsAppend {
            let res = send_item_via_smtp(
                db,
                connector,
                oauth_key,
                &item,
                &acct.provider_id,
                &raw_eml,
                now_ms,
                timeout,
            );
            match res {
                Ok(()) => {
                    report.smtp_sent += 1;
                    if sent_policy == ProviderSentPolicy::AutoArchivedByServer {
                        db.transition_outbound_status(
                            &item.id,
                            OutboundSendStatus::Completed,
                            item.attempts + 1,
                            None,
                        )?;
                        report.completed += 1;
                        continue;
                    }
                    // Checkpoint right after SMTP succeeds so crashes never duplicate SMTP sends.
                    db.transition_outbound_status(
                        &item.id,
                        OutboundSendStatus::SentNeedsAppend,
                        item.attempts + 1,
                        None,
                    )?;
                }
                Err(err) => {
                    db.transition_outbound_status(
                        &item.id,
                        OutboundSendStatus::Ready,
                        item.attempts + 1,
                        Some(&err),
                    )?;
                    report.failed += 1;
                    continue;
                }
            }
        }

        // Step B: Append to Sent mailbox when provider does not auto-archive.
        if sent_policy == ProviderSentPolicy::AppendToSent {
            match append_item_to_sent(db, connector, oauth_key, &item, &raw_eml, now_ms, timeout) {
                Ok(()) => {
                    db.transition_outbound_status(
                        &item.id,
                        OutboundSendStatus::Completed,
                        item.attempts + 1,
                        None,
                    )?;
                    report.imap_appended += 1;
                    report.completed += 1;
                }
                Err(err) => {
                    db.transition_outbound_status(
                        &item.id,
                        OutboundSendStatus::SentNeedsAppend,
                        item.attempts + 1,
                        Some(&err),
                    )?;
                    report.failed += 1;
                }
            }
        }
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn send_item_via_smtp(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    item: &OutboundQueueRecord,
    provider_id: &str,
    raw_eml: &[u8],
    now_ms: i64,
    timeout: Duration,
) -> Result<(), String> {
    let endpoint = db
        .get_account_endpoint(&item.account_id)?
        .ok_or_else(|| format!("missing endpoint for `{}`", item.account_id))?;
    let auth = resolve_account_auth(
        db,
        connector,
        oauth_key,
        &item.account_id,
        provider_id,
        &endpoint,
        now_ms,
        timeout,
    )?;
    let recipients: Vec<String> = serde_json::from_str(&item.recipients_json)
        .map_err(|e| format!("decode recipients failed: {e}"))?;
    let creds = match &auth {
        ActiveProtocolAuth::Password { username, password } => SmtpAuthCredentials::Plain {
            username,
            password,
        },
        ActiveProtocolAuth::XOAuth2 {
            username,
            access_token,
        } => SmtpAuthCredentials::XOAuth2 {
            username,
            access_token,
        },
    };
    let send_res = SmtpClient::connect_and_send_detailed(
        connector,
        SmtpSendRequest {
            host: &endpoint.smtp_host,
            port: endpoint.smtp_port,
            tls_mode: endpoint.smtp_tls,
            timeout,
            creds,
            from: &item.from_address,
            recipients: &recipients,
            raw_eml,
        },
    );
    match send_res {
        Ok(bytes_sent) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.smtp_host,
                reason: format!("SMTP submit {}", item.smtp_message_id),
                bytes_sent,
                allowed: true,
            })?;
            Ok(())
        }
        Err((bytes_sent, err)) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.smtp_host,
                reason: format!("SMTP submit failed {}: {err}", item.smtp_message_id),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}

fn append_item_to_sent(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    oauth_key: &SecretKey,
    item: &OutboundQueueRecord,
    raw_eml: &[u8],
    now_ms: i64,
    timeout: Duration,
) -> Result<(), String> {
    let (mut client, endpoint, _) =
        connect_authenticated_imap(db, connector, oauth_key, &item.account_id, now_ms, timeout)?;
    let sent_mailbox = if let Some(override_name) = endpoint.sent_folder_override.clone() {
        override_name
    } else {
        let folders = db.list_folders(Some(&item.account_id))?;
        folders
            .into_iter()
            .find(|f| f.kind == FolderKind::Sent)
            .map(|f| f.remote_name)
            .unwrap_or_else(|| "Sent".to_owned())
    };
    let append_res = client.append_message(&sent_mailbox, "\\Seen", raw_eml);
    let bytes_sent = client.bytes_sent;
    client.logout();
    match append_res {
        Ok(()) => {
            db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("IMAP APPEND Sent {}", item.smtp_message_id),
                bytes_sent,
                allowed: true,
            })?;
            Ok(())
        }
        Err(err) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: endpoint.imap_host,
                reason: format!("IMAP APPEND Sent failed {}: {err}", item.smtp_message_id),
                bytes_sent,
                allowed: false,
            });
            Err(err)
        }
    }
}
