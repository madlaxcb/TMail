//! Pure-Rust JMAP (RFC 8620 Core + RFC 8621 Mail) client over `StrictTlsConnector`.
//!
//! Zero unsafe code, zero cleartext HTTP fallback, strict bounded JSON/blob downloads,
//! incremental `Email/changes` state cursors, and mandatory `EgressCategory::MailTransport`
//! ledger accounting.

use crate::http_wire::{HttpReadLimits, read_http_response};
use crate::tls::StrictTlsConnector;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use mail_core::EgressCategory;
use mail_core::domain::{
    FolderRecord, JmapEndpointRecord, MessageRecord, PendingActionKind, SyncCursorRecord,
};
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::presentation::FolderKind;
use mail_storage::blob_store::{BlobKind, EncryptedBlobStore};
use mail_storage::db::MailDatabase;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

const MAX_JMAP_HTTP_BYTES: usize = 32 * 1024 * 1024;
const JMAP_MAIL_CAPABILITY: &str = "urn:ietf:params:jmap:mail";
const JMAP_SUBMISSION_CAPABILITY: &str = "urn:ietf:params:jmap:submission";

#[derive(Clone)]
pub enum JmapAuth {
    Bearer(Zeroizing<String>),
    Basic {
        username: String,
        password: Zeroizing<String>,
    },
}

impl std::fmt::Debug for JmapAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("JmapAuth::Bearer([REDACTED])"),
            Self::Basic { username, .. } => f
                .debug_struct("JmapAuth::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

impl JmapAuth {
    fn auth_header(&self) -> Zeroizing<String> {
        match self {
            Self::Bearer(tok) => Zeroizing::new(format!("Bearer {}", tok.as_str())),
            Self::Basic { username, password } => {
                let raw = Zeroizing::new(format!("{username}:{}", password.as_str()));
                Zeroizing::new(format!("Basic {}", B64.encode(raw.as_bytes())))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JmapSessionInfo {
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    pub primary_account_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JmapSyncReport {
    pub folders_synced: usize,
    pub messages_upserted: usize,
    pub next_mailbox_state: Option<String>,
    pub next_email_state: Option<String>,
}

struct JmapHttpErr {
    host: String,
    bytes_sent: u64,
    message: String,
}

fn jmap_https_request(
    connector: &StrictTlsConnector,
    method: &str,
    target_url: &str,
    auth: &JmapAuth,
    json_body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>, u64, String), JmapHttpErr> {
    jmap_https_request_with_type(
        connector,
        method,
        target_url,
        auth,
        "application/json",
        json_body,
        timeout,
    )
}

fn jmap_https_request_with_type(
    connector: &StrictTlsConnector,
    method: &str,
    target_url: &str,
    auth: &JmapAuth,
    content_type: &str,
    body_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>, u64, String), JmapHttpErr> {
    let url = Url::parse(target_url.trim()).map_err(|e| JmapHttpErr {
        host: "invalid-jmap-url".to_owned(),
        bytes_sent: 0,
        message: format!("invalid JMAP URL: {e}"),
    })?;
    let host = url
        .host_str()
        .ok_or_else(|| JmapHttpErr {
            host: "invalid-jmap-url".to_owned(),
            bytes_sent: 0,
            message: "JMAP URL missing host".to_owned(),
        })?
        .to_owned();
    if !url.scheme().eq_ignore_ascii_case("https") {
        return Err(JmapHttpErr {
            host,
            bytes_sent: 0,
            message: "JMAP requires HTTPS over StrictTlsConnector (cleartext refused)".to_owned(),
        });
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let mut path = url.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    let host_hdr = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let auth_hdr = auth.auth_header();
    let mut req = Zeroizing::new(format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        auth_hdr.as_str()
    ));
    if let Some(body) = body_bytes {
        req.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ));
    } else {
        req.push_str("\r\n");
    }

    let mut tls = connector
        .connect_implicit_tls(&host, port, timeout)
        .map_err(|message| JmapHttpErr {
            host: host.clone(),
            bytes_sent: 0,
            message,
        })?;
    let mut bytes_sent = 0u64;
    if let Err(e) = tls.write_all(req.as_bytes()) {
        return Err(JmapHttpErr {
            host,
            bytes_sent,
            message: format!("write JMAP HTTP headers failed: {e}"),
        });
    }
    bytes_sent = bytes_sent.saturating_add(req.len() as u64);
    if let Some(body) = body_bytes {
        if let Err(e) = tls.write_all(body) {
            return Err(JmapHttpErr {
                host,
                bytes_sent,
                message: format!("write JMAP HTTP body failed: {e}"),
            });
        }
        bytes_sent = bytes_sent.saturating_add(body.len() as u64);
    }
    if let Err(e) = tls.flush() {
        return Err(JmapHttpErr {
            host,
            bytes_sent,
            message: format!("flush JMAP HTTP failed: {e}"),
        });
    }

    let limits = HttpReadLimits::new(MAX_JMAP_HTTP_BYTES, timeout);
    let resp = read_http_response(&mut tls, &limits).map_err(|e| JmapHttpErr {
        host: host.clone(),
        bytes_sent,
        message: format!("read JMAP response failed: {e}"),
    })?;

    Ok((resp.status, resp.body, bytes_sent, host))
}

fn jmap_registrable_suffix(host: &str) -> String {
    const MULTI_PART_TLDS: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br", "co.in", "com.tw",
        "org.tw", "com.hk", "com.sg", "co.kr",
    ];
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.len() <= 2 {
        return norm;
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_PART_TLDS.iter().any(|&t| t == last2) && labels.len() >= 3 {
        format!("{}.{last2}", labels[labels.len() - 3])
    } else {
        last2
    }
}

/// Validates discovered JMAP Session URLs (`apiUrl`/`downloadUrl`/`uploadUrl`)
/// to prevent sending `Authorization` headers to cross-origin or private SSRF targets.
pub fn validate_jmap_discovered_url(session_url: &str, target_url: &str) -> Result<(), String> {
    let base = Url::parse(session_url).map_err(|e| format!("invalid JMAP session URL: {e}"))?;
    let target = Url::parse(target_url).map_err(|e| format!("invalid JMAP discovered URL: {e}"))?;
    if target.scheme() != "https" {
        return Err(format!(
            "JMAP discovered URL `{target_url}` must use https://"
        ));
    }
    let base_host = base
        .host_str()
        .ok_or_else(|| "JMAP session URL missing host".to_owned())?
        .to_ascii_lowercase();
    let target_host = target
        .host_str()
        .ok_or_else(|| "JMAP discovered URL missing host".to_owned())?
        .to_ascii_lowercase();
    let base_is_loopback =
        base_host == "localhost" || base_host == "127.0.0.1" || base_host == "::1";
    let target_is_loopback =
        target_host == "localhost" || target_host == "127.0.0.1" || target_host == "::1";
    let allow_test_same_loopback =
        cfg!(test) && base_is_loopback && target_is_loopback && base_host == target_host;
    if let Ok(ip) = target_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
    {
        if crate::privacy_proxy::is_forbidden_ip(ip) && !allow_test_same_loopback {
            return Err(format!(
                "JMAP discovered URL targets forbidden IP `{ip}`"
            ));
        }
    } else if !allow_test_same_loopback
        && (target_host == "localhost"
            || target_host.ends_with(".localhost")
            || target_host.ends_with(".local")
            || target_host.ends_with(".internal"))
    {
        return Err(format!(
            "JMAP discovered URL targets internal host `{target_host}`"
        ));
    }
    if target_host != base_host {
        let base_site = jmap_registrable_suffix(&base_host);
        let target_site = jmap_registrable_suffix(&target_host);
        if base_site != target_site || !base_site.contains('.') {
            return Err(format!(
                "JMAP discovered URL host `{target_host}` does not align with session host `{base_host}`"
            ));
        }
    }
    Ok(())
}

/// Discovers JMAP RFC 8620 Session object (`GET /.well-known/jmap` or explicit URL).
pub fn discover_jmap_session(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    session_url: &str,
    auth: &JmapAuth,
    timeout: Duration,
    now_ms: i64,
) -> Result<JmapSessionInfo, String> {
    let (status, body, sent_bytes, host) =
        match jmap_https_request(connector, "GET", session_url, auth, None, timeout) {
            Ok(v) => v,
            Err(e) => {
                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_ms,
                    category: EgressCategory::MailTransport,
                    target_host: e.host,
                    reason: format!("JMAP Session discovery error: {}", e.message),
                    bytes_sent: e.bytes_sent,
                    allowed: false,
                });
                return Err(e.message);
            }
        };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::MailTransport,
        target_host: host,
        reason: format!("JMAP Session discovery (HTTP {status})"),
        bytes_sent: sent_bytes,
        allowed: (200..300).contains(&status),
    });
    if !(200..300).contains(&status) {
        return Err(format!("JMAP session discovery failed with HTTP {status}"));
    }
    let val: Value =
        serde_json::from_slice(&body).map_err(|e| format!("parse JMAP Session JSON: {e}"))?;
    let api_url = val
        .get("apiUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| "JMAP Session missing `apiUrl`".to_owned())?
        .to_owned();
    validate_jmap_discovered_url(session_url, &api_url)?;
    let download_url = val
        .get("downloadUrl")
        .and_then(Value::as_str)
        .unwrap_or(&api_url)
        .to_owned();
    validate_jmap_discovered_url(session_url, &download_url)?;
    let upload_url = val
        .get("uploadUrl")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if !upload_url.is_empty() {
        validate_jmap_discovered_url(session_url, &upload_url)?;
    }
    let primary_account_id = val
        .get("primaryAccounts")
        .and_then(|p| p.get(JMAP_MAIL_CAPABILITY))
        .and_then(Value::as_str)
        .ok_or_else(|| "JMAP Session missing primary mail account".to_owned())?
        .to_owned();
    Ok(JmapSessionInfo {
        api_url,
        download_url,
        upload_url,
        primary_account_id,
    })
}

fn map_jmap_role(role: Option<&str>, name: &str) -> FolderKind {
    match role.unwrap_or("").to_ascii_lowercase().as_str() {
        "inbox" => FolderKind::Inbox,
        "sent" => FolderKind::Sent,
        "drafts" => FolderKind::Drafts,
        "trash" => FolderKind::Trash,
        "junk" | "spam" => FolderKind::Spam,
        "archive" => FolderKind::Archive,
        _ if name.eq_ignore_ascii_case("inbox") => FolderKind::Inbox,
        _ => FolderKind::Custom,
    }
}

/// Synchronizes mailboxes and email metadata incrementally via JMAP (`Email/query` + `Email/get`
/// initially, or `Email/changes` + `Email/get` when `email_state` cursor exists).
#[allow(clippy::too_many_arguments)]
pub fn sync_jmap_account_incremental(
    db: &MailDatabase,
    _blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    ep: &JmapEndpointRecord,
    auth: &JmapAuth,
    cursor_opt: Option<&SyncCursorRecord>,
    window_limit: usize,
    timeout: Duration,
    now_ms: i64,
) -> Result<JmapSyncReport, String> {
    let limit = window_limit.clamp(1, 500);
    let email_since = cursor_opt.and_then(|c| c.email_state.clone());

    let method_calls = if let Some(ref since_state) = email_since {
        json!([
            ["Mailbox/get", { "accountId": ep.primary_account_id }, "mb"],
            ["Email/changes", { "accountId": ep.primary_account_id, "sinceState": since_state, "maxChanges": limit }, "chg"],
            ["Email/get", {
                "accountId": ep.primary_account_id,
                "#ids": { "resultOf": "chg", "name": "Email/changes", "path": "/created" },
                "properties": ["id", "blobId", "threadId", "mailboxIds", "keywords", "from", "subject", "receivedAt", "preview", "hasAttachment", "messageId", "inReplyTo"]
            }, "eg"]
        ])
    } else {
        json!([
            ["Mailbox/get", { "accountId": ep.primary_account_id }, "mb"],
            ["Email/query", {
                "accountId": ep.primary_account_id,
                "sort": [{ "property": "receivedAt", "isAscending": false }],
                "limit": limit
            }, "eq"],
            ["Email/get", {
                "accountId": ep.primary_account_id,
                "#ids": { "resultOf": "eq", "name": "Email/query", "path": "/ids" },
                "properties": ["id", "blobId", "threadId", "mailboxIds", "keywords", "from", "subject", "receivedAt", "preview", "hasAttachment", "messageId", "inReplyTo"]
            }, "eg"]
        ])
    };

    let req_body = serde_json::to_vec(&json!({
        "using": ["urn:ietf:params:jmap:core", JMAP_MAIL_CAPABILITY],
        "methodCalls": method_calls
    }))
    .map_err(|e| format!("encode JMAP request failed: {e}"))?;

    let (status, body, sent_bytes, host) = match jmap_https_request(
        connector,
        "POST",
        &ep.api_url,
        auth,
        Some(&req_body),
        timeout,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: e.host,
                reason: format!("JMAP sync batch error: {}", e.message),
                bytes_sent: e.bytes_sent,
                allowed: false,
            });
            return Err(e.message);
        }
    };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::MailTransport,
        target_host: host,
        reason: format!("JMAP sync batch (HTTP {status})"),
        bytes_sent: sent_bytes,
        allowed: (200..300).contains(&status),
    });
    if !(200..300).contains(&status) {
        return Err(format!("JMAP API request failed with HTTP {status}"));
    }

    let resp: Value =
        serde_json::from_slice(&body).map_err(|e| format!("parse JMAP API response: {e}"))?;
    let mres = resp
        .get("methodResponses")
        .and_then(Value::as_array)
        .ok_or_else(|| "JMAP response missing methodResponses".to_owned())?;

    let mut report = JmapSyncReport::default();
    let mut mb_id_to_folder_id: HashMap<String, String> = HashMap::new();

    for entry in mres {
        let Some(arr) = entry.as_array() else { continue };
        let name = arr.first().and_then(Value::as_str).unwrap_or("");
        let payload = arr.get(1).unwrap_or(&Value::Null);
        match name {
            "Mailbox/get" => {
                report.next_mailbox_state = payload
                    .get("state")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                if let Some(list) = payload.get("list").and_then(Value::as_array) {
                    for mb in list {
                        let mb_id = mb.get("id").and_then(Value::as_str).unwrap_or("");
                        let mb_name = mb.get("name").and_then(Value::as_str).unwrap_or("Folder");
                        let role = mb.get("role").and_then(Value::as_str);
                        let kind = map_jmap_role(role, mb_name);
                        // Always namespace JMAP folder IDs per account to avoid primary-key collisions.
                        let local_id = format!("{}:jmap:{}", ep.account_id, mb_id);
                        db.upsert_folder(&FolderRecord {
                            id: local_id.clone(),
                            account_id: ep.account_id.clone(),
                            remote_name: mb_id.to_owned(),
                            label: mb_name.to_owned(),
                            kind,
                            uid_validity: 0,
                            uid_next: 1,
                            highest_modseq: 0,
                            unread_count: mb
                                .get("unreadEmails")
                                .and_then(Value::as_u64)
                                .unwrap_or(0) as u32,
                            total_count: mb
                                .get("totalEmails")
                                .and_then(Value::as_u64)
                                .unwrap_or(0) as u32,
                        })?;
                        mb_id_to_folder_id.insert(mb_id.to_owned(), local_id);
                        report.folders_synced += 1;
                    }
                }
            }
            "Email/changes" => {
                report.next_email_state = payload
                    .get("newState")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            "Email/get" => {
                if report.next_email_state.is_none() {
                    report.next_email_state = payload
                        .get("state")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if let Some(list) = payload.get("list").and_then(Value::as_array) {
                    for item in list {
                        let email_id = item.get("id").and_then(Value::as_str).unwrap_or("");
                        if email_id.is_empty() {
                            continue;
                        }
                        let folder_id = item
                            .get("mailboxIds")
                            .and_then(Value::as_object)
                            .and_then(|obj| obj.keys().next())
                            .and_then(|mb| mb_id_to_folder_id.get(mb))
                            .cloned()
                            .unwrap_or_else(|| "inbox".to_owned());
                        let first_from = item
                            .get("from")
                            .and_then(Value::as_array)
                            .and_then(|a| a.first());
                        let sender_name = first_from
                            .and_then(|f| f.get("name").and_then(Value::as_str))
                            .unwrap_or("Unknown")
                            .to_owned();
                        let sender_address = first_from
                            .and_then(|f| f.get("email").and_then(Value::as_str))
                            .unwrap_or("unknown@jmap.invalid")
                            .to_owned();
                        let subject = item
                            .get("subject")
                            .and_then(Value::as_str)
                            .unwrap_or("(no subject)")
                            .to_owned();
                        let preview = item
                            .get("preview")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let thread_id = item
                            .get("threadId")
                            .and_then(Value::as_str)
                            .unwrap_or(email_id)
                            .to_owned();
                        let kw = item.get("keywords").and_then(Value::as_object);
                        let seen = kw.is_some_and(|k| k.get("$seen").and_then(Value::as_bool) == Some(true));
                        let starred =
                            kw.is_some_and(|k| k.get("$flagged").and_then(Value::as_bool) == Some(true));
                        let has_att = item
                            .get("hasAttachment")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let message_id = item
                            .get("messageId")
                            .and_then(Value::as_array)
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let in_reply_to = item
                            .get("inReplyTo")
                            .and_then(Value::as_array)
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let blob_id = item
                            .get("blobId")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let jmap_meta = json!({
                            "jmap_email_id": email_id,
                            "jmap_blob_id": blob_id,
                        })
                        .to_string();

                        let msg = MessageRecord {
                            id: format!("jmap-{}-{email_id}", ep.account_id),
                            account_id: ep.account_id.clone(),
                            folder_id,
                            uid: None,
                            gm_msgid: None,
                            gm_thrid: None,
                            message_id,
                            in_reply_to,
                            references_header: None,
                            thread_id,
                            subject,
                            sender_name,
                            sender_address,
                            recipients_json: "[]".to_owned(),
                            date_epoch_ms: now_ms,
                            time_label: "JMAP".to_owned(),
                            date_group: "Today".to_owned(),
                            preview: preview.clone(),
                            tags_json: "[]".to_owned(),
                            spf_pass: false,
                            dkim_pass: false,
                            dmarc_pass: false,
                            unread: !seen,
                            starred,
                            has_attachments: has_att,
                            phishing_warning: false,
                            scan_state: None,
                            mime_plan_version: 1,
                            mime_plan_json: Some(jmap_meta),
                            raw_blob_uuid: None,
                            reparse_version: 1,
                        };
                        db.upsert_message(&msg, &preview)?;
                        report.messages_upserted += 1;
                    }
                }
            }
            _ => {}
        }
    }

    Ok(report)
}

/// Fetches a raw RFC 5322 blob via JMAP `downloadUrl` and stores it AEAD-sealed in `BlobKind::RawMessage`.
#[allow(clippy::too_many_arguments)]
pub fn fetch_jmap_raw_blob(
    db: &MailDatabase,
    blobs: &EncryptedBlobStore,
    connector: &StrictTlsConnector,
    ep: &JmapEndpointRecord,
    blob_id: &str,
    auth: &JmapAuth,
    timeout: Duration,
    now_ms: i64,
) -> Result<(String, Vec<u8>), String> {
    let url = ep
        .download_url
        .replace("{accountId}", &ep.primary_account_id)
        .replace("{blobId}", blob_id)
        .replace("{name}", "message.eml")
        .replace("{type}", "message%2Frfc822");
    let (status, bytes, sent_bytes, host) =
        match jmap_https_request(connector, "GET", &url, auth, None, timeout) {
            Ok(v) => v,
            Err(e) => {
                let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                    id: 0,
                    timestamp_ms: now_ms,
                    category: EgressCategory::MailTransport,
                    target_host: e.host,
                    reason: format!("JMAP downloadUrl blob {blob_id} error: {}", e.message),
                    bytes_sent: e.bytes_sent,
                    allowed: false,
                });
                return Err(e.message);
            }
        };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::MailTransport,
        target_host: host,
        reason: format!("JMAP downloadUrl blob {blob_id} (HTTP {status})"),
        bytes_sent: sent_bytes,
        allowed: (200..300).contains(&status),
    });
    if !(200..300).contains(&status) {
        return Err(format!("JMAP blob download failed with HTTP {status}"));
    }
    let receipt = blobs.put_blob(&ep.account_id, BlobKind::RawMessage, &bytes)?;
    Ok((receipt.uuid, bytes))
}

/// Parses JMAP `(email_id, blob_id)` metadata persisted inside `MessageRecord::mime_plan_json`.
pub fn parse_jmap_message_meta(mime_plan_json: Option<&str>) -> Option<(Option<String>, Option<String>)> {
    let raw = mime_plan_json?;
    let val: Value = serde_json::from_str(raw).ok()?;
    let eid = val
        .get("jmap_email_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let bid = val
        .get("jmap_blob_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if eid.is_none() && bid.is_none() {
        None
    } else {
        Some((eid, bid))
    }
}

/// Uploads an anonymized/E2EE RFC 5322 email via `uploadUrl` and submits it via
/// `Email/import` + `EmailSubmission/set` over Strict TLS, logging all transport egress.
#[allow(clippy::too_many_arguments)]
pub fn submit_jmap_raw_email(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    ep: &JmapEndpointRecord,
    auth: &JmapAuth,
    from_email: &str,
    recipients: &[String],
    raw_eml: &[u8],
    timeout: Duration,
    now_ms: i64,
) -> Result<String, String> {
    if ep.upload_url.trim().is_empty() {
        return Err("JMAP endpoint missing `uploadUrl`; re-discover session first".to_owned());
    }
    let up_url = ep
        .upload_url
        .replace("{accountId}", &ep.primary_account_id);
    let (up_status, up_body, up_sent, up_host) = match jmap_https_request_with_type(
        connector,
        "POST",
        &up_url,
        auth,
        "message/rfc822",
        Some(raw_eml),
        timeout,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: e.host,
                reason: format!("JMAP uploadUrl error: {}", e.message),
                bytes_sent: e.bytes_sent,
                allowed: false,
            });
            return Err(e.message);
        }
    };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::MailTransport,
        target_host: up_host,
        reason: format!("JMAP uploadUrl RFC5322 payload (HTTP {up_status})"),
        bytes_sent: up_sent,
        allowed: (200..300).contains(&up_status),
    });
    if !(200..300).contains(&up_status) {
        return Err(format!("JMAP upload failed with HTTP {up_status}"));
    }
    let up_val: Value =
        serde_json::from_slice(&up_body).map_err(|e| format!("parse JMAP upload response: {e}"))?;
    let blob_id = up_val
        .get("blobId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "JMAP upload response missing `blobId`".to_owned())?;

    let folders = db.list_folders(Some(&ep.account_id)).unwrap_or_default();
    let sent_mb_id = folders
        .iter()
        .find(|f| f.kind == FolderKind::Sent && !f.remote_name.is_empty())
        .or_else(|| folders.iter().find(|f| !f.remote_name.is_empty()))
        .map(|f| f.remote_name.clone())
        .unwrap_or_else(|| "sent".to_owned());

    let rcpt_to: Vec<Value> = recipients
        .iter()
        .map(|addr| json!({ "email": addr }))
        .collect();
    let submit_req = serde_json::to_vec(&json!({
        "using": [
            "urn:ietf:params:jmap:core",
            JMAP_MAIL_CAPABILITY,
            JMAP_SUBMISSION_CAPABILITY
        ],
        "methodCalls": [
            [
                "Email/import",
                {
                    "accountId": ep.primary_account_id,
                    "emails": {
                        "msg1": {
                            "blobId": blob_id,
                            "mailboxIds": { sent_mb_id: true },
                            "keywords": { "$seen": true }
                        }
                    }
                },
                "imp"
            ],
            [
                "EmailSubmission/set",
                {
                    "accountId": ep.primary_account_id,
                    "create": {
                        "sub1": {
                            "emailId": "#msg1",
                            "envelope": {
                                "mailFrom": { "email": from_email },
                                "rcptTo": rcpt_to
                            }
                        }
                    }
                },
                "sub"
            ]
        ]
    }))
    .map_err(|e| format!("encode JMAP submit request failed: {e}"))?;

    let (api_status, api_body, api_sent, api_host) = match jmap_https_request(
        connector,
        "POST",
        &ep.api_url,
        auth,
        Some(&submit_req),
        timeout,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: e.host,
                reason: format!("JMAP EmailSubmission error: {}", e.message),
                bytes_sent: e.bytes_sent,
                allowed: false,
            });
            return Err(e.message);
        }
    };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::MailTransport,
        target_host: api_host,
        reason: format!("JMAP Email/import + EmailSubmission/set (HTTP {api_status})"),
        bytes_sent: api_sent,
        allowed: (200..300).contains(&api_status),
    });
    if !(200..300).contains(&api_status) {
        return Err(format!("JMAP EmailSubmission failed with HTTP {api_status}"));
    }

    let resp: Value = serde_json::from_slice(&api_body)
        .map_err(|e| format!("parse JMAP EmailSubmission response: {e}"))?;
    let sub_id = resp
        .get("methodResponses")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter().find_map(|entry| {
                let parts = entry.as_array()?;
                if parts.first()?.as_str()? == "EmailSubmission/set" {
                    parts
                        .get(1)?
                        .get("created")?
                        .get("sub1")?
                        .get("id")?
                        .as_str()
                        .map(str::to_owned)
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| format!("jmap-sub-{blob_id}"));
    Ok(sub_id)
}

/// Replays queued local `pending_actions` (Read/Unread/Star/Move/Delete) to JMAP `Email/set`.
pub fn replay_jmap_pending_actions(
    db: &MailDatabase,
    connector: &StrictTlsConnector,
    ep: &JmapEndpointRecord,
    auth: &JmapAuth,
    timeout: Duration,
    now_ms: i64,
) -> Result<usize, String> {
    let pending: Vec<_> = db
        .list_pending_actions()?
        .into_iter()
        .filter(|a| a.account_id == ep.account_id)
        .collect();
    if pending.is_empty() {
        return Ok(0);
    }

    let id_prefix = format!("jmap-{}-", ep.account_id);
    let mut updates = serde_json::Map::new();
    let mut destroys: Vec<Value> = Vec::new();
    let mut matched_ids: Vec<String> = Vec::new();

    let merge_patch = |map: &mut serde_json::Map<String, Value>, id: String, patch: Value| {
        if let Some(Value::Object(existing)) = map.get_mut(&id) {
            if let Value::Object(new_fields) = patch {
                for (k, v) in new_fields {
                    existing.insert(k, v);
                }
            }
        } else {
            map.insert(id, patch);
        }
    };
    let mut action_targets: Vec<(String, String)> = Vec::new();
    for act in &pending {
        let msg_opt = db.get_message_by_id(&act.message_id)?;
        let email_id = msg_opt
            .as_ref()
            .and_then(|m| parse_jmap_message_meta(m.mime_plan_json.as_deref()))
            .and_then(|(eid, _)| eid)
            .or_else(|| act.message_id.strip_prefix(&id_prefix).map(str::to_owned));
        let Some(remote_id) = email_id else {
            continue;
        };
        match act.kind {
            PendingActionKind::MarkRead => {
                merge_patch(&mut updates, remote_id.clone(), json!({ "keywords/$seen": true }));
                matched_ids.push(act.id.clone());
                action_targets.push((act.id.clone(), remote_id));
            }
            PendingActionKind::MarkUnread => {
                merge_patch(&mut updates, remote_id.clone(), json!({ "keywords/$seen": Value::Null }));
                matched_ids.push(act.id.clone());
                action_targets.push((act.id.clone(), remote_id));
            }
            PendingActionKind::SetStarred => {
                let add = act.payload_json.contains("\"starred\":true");
                let patch = if add {
                    json!({ "keywords/$flagged": true })
                } else {
                    json!({ "keywords/$flagged": Value::Null })
                };
                merge_patch(&mut updates, remote_id.clone(), patch);
                matched_ids.push(act.id.clone());
                action_targets.push((act.id.clone(), remote_id));
            }
            PendingActionKind::MoveFolder => {
                if let Ok(v) = serde_json::from_str::<Value>(&act.payload_json) {
                    if let Some(dest) = v.get("dest_remote_name").and_then(Value::as_str) {
                        merge_patch(
                            &mut updates,
                            remote_id.clone(),
                            json!({ "mailboxIds": { dest: true } }),
                        );
                        matched_ids.push(act.id.clone());
                        action_targets.push((act.id.clone(), remote_id));
                    }
                }
            }
            PendingActionKind::DeleteMessage => {
                if !destroys.iter().any(|v| v.as_str() == Some(remote_id.as_str())) {
                    destroys.push(Value::String(remote_id.clone()));
                }
                matched_ids.push(act.id.clone());
                action_targets.push((act.id.clone(), remote_id));
            }
            PendingActionKind::SendDraft => {
                matched_ids.push(act.id.clone());
            }
        }
    }

    if updates.is_empty() && destroys.is_empty() {
        for aid in &matched_ids {
            let _ = db.complete_pending_action(aid);
        }
        return Ok(matched_ids.len());
    }

    let mut set_arg = serde_json::Map::new();
    set_arg.insert("accountId".to_owned(), json!(ep.primary_account_id));
    if !updates.is_empty() {
        set_arg.insert("update".to_owned(), Value::Object(updates));
    }
    if !destroys.is_empty() {
        set_arg.insert("destroy".to_owned(), Value::Array(destroys));
    }
    let body_bytes = serde_json::to_vec(&json!({
        "using": ["urn:ietf:params:jmap:core", JMAP_MAIL_CAPABILITY],
        "methodCalls": [["Email/set", Value::Object(set_arg), "es"]]
    }))
    .map_err(|e| format!("encode JMAP Email/set request failed: {e}"))?;

    let (status, resp_body, sent_bytes, host) = match jmap_https_request(
        connector,
        "POST",
        &ep.api_url,
        auth,
        Some(&body_bytes),
        timeout,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = db.record_ledger_entry(&OutboundLedgerEntry {
                id: 0,
                timestamp_ms: now_ms,
                category: EgressCategory::MailTransport,
                target_host: e.host,
                reason: format!("JMAP Email/set replay error: {}", e.message),
                bytes_sent: e.bytes_sent,
                allowed: false,
            });
            return Err(e.message);
        }
    };
    let _ = db.record_ledger_entry(&OutboundLedgerEntry {
        id: 0,
        timestamp_ms: now_ms,
        category: EgressCategory::MailTransport,
        target_host: host,
        reason: format!("JMAP Email/set replay (HTTP {status})"),
        bytes_sent: sent_bytes,
        allowed: (200..300).contains(&status),
    });
    if !(200..300).contains(&status) {
        return Err(format!("JMAP Email/set replay failed with HTTP {status}"));
    }

    // Respect JMAP method-level partial failures (`notUpdated` / `notDestroyed`).
    let mut failed_remote_ids = std::collections::HashSet::new();
    if let Ok(resp_json) = serde_json::from_slice::<Value>(&resp_body) {
        if let Some(calls) = resp_json.get("methodResponses").and_then(Value::as_array) {
            for call in calls {
                if call.get(0).and_then(Value::as_str) == Some("Email/set") {
                    if let Some(res_obj) = call.get(1) {
                        for err_map_key in ["notUpdated", "notDestroyed"] {
                            if let Some(obj) = res_obj.get(err_map_key).and_then(Value::as_object) {
                                for k in obj.keys() {
                                    failed_remote_ids.insert(k.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut completed = 0usize;
    for aid in &matched_ids {
        let is_failed = action_targets
            .iter()
            .any(|(id, rid)| id == aid && failed_remote_ids.contains(rid));
        if is_failed {
            let _ = db.record_pending_action_attempt(aid);
        } else {
            let _ = db.complete_pending_action(aid);
            completed += 1;
        }
    }
    Ok(completed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::domain::AccountRecord;
    use mail_core::presentation::AccountSyncState;
    use mail_storage::crypto::SecretKey;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn jmap_session_discovery_incremental_changes_and_blob_fetch_over_strict_tls() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        #[allow(deprecated)]
        let prov = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(prov)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der.into())
                .unwrap(),
        );
        let connector = StrictTlsConnector::with_custom_root_store(Arc::new(roots)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg_clone = Arc::clone(&srv_cfg);

        let srv = std::thread::spawn(move || {
            for step in 0..4 {
                let Ok((sock, _)) = listener.accept() else { break };
                let conn = ServerConnection::new(Arc::clone(&cfg_clone)).unwrap();
                let mut tls = StreamOwned::new(conn, sock);
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf);
                let (ctype, body): (&str, String) = match step {
                    0 => (
                        "application/json",
                        format!(
                            "{{\"apiUrl\":\"https://localhost:{port}/jmap/api\",\"downloadUrl\":\"https://localhost:{port}/jmap/download/{{accountId}}/{{blobId}}/{{name}}\",\"uploadUrl\":\"https://localhost:{port}/jmap/upload/{{accountId}}\",\"primaryAccounts\":{{\"urn:ietf:params:jmap:mail\":\"u1\"}}}}"
                        ),
                    ),
                    1 => (
                        "application/json",
                        json!({
                            "methodResponses": [
                                ["Mailbox/get", { "state": "m1", "list": [{ "id": "mb-inbox", "name": "Inbox", "role": "inbox", "unreadEmails": 1, "totalEmails": 1 }] }, "mb"],
                                ["Email/query", { "ids": ["e1"] }, "eq"],
                                ["Email/get", { "state": "s1", "list": [{ "id": "e1", "blobId": "b1", "threadId": "t1", "mailboxIds": {"mb-inbox": true}, "keywords": {}, "from": [{"name": "Alice", "email": "alice@jmap.invalid"}], "subject": "JMAP Hello", "preview": "Initial body", "hasAttachment": false }] }, "eg"]
                            ]
                        }).to_string(),
                    ),
                    2 => (
                        "application/json",
                        json!({
                            "methodResponses": [
                                ["Mailbox/get", { "state": "m2", "list": [{ "id": "mb-inbox", "name": "Inbox", "role": "inbox", "unreadEmails": 2, "totalEmails": 2 }] }, "mb"],
                                ["Email/changes", { "newState": "s2", "created": ["e2"] }, "chg"],
                                ["Email/get", { "state": "s2", "list": [{ "id": "e2", "threadId": "t1", "mailboxIds": {"mb-inbox": true}, "keywords": {"$flagged": true}, "from": [{"name": "Bob", "email": "bob@jmap.invalid"}], "subject": "Re: JMAP Hello", "preview": "Incremental delta", "hasAttachment": false }] }, "eg"]
                            ]
                        }).to_string(),
                    ),
                    _ => (
                        "message/rfc822",
                        "From: alice@jmap.invalid\r\nSubject: JMAP Raw\r\n\r\nRaw body".to_owned(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        });

        let dir = std::env::temp_dir().join(format!("tmail-jmap-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = MailDatabase::open_encrypted(&dir.join("mail.db"), &SecretKey::random().unwrap()).unwrap();
        let blobs = EncryptedBlobStore::new(&dir.join("blobs"), SecretKey::random().unwrap()).unwrap();
        db.upsert_account(&AccountRecord {
            id: "acct-jmap".to_owned(),
            label: "JMAP".to_owned(),
            email: "me@jmap.invalid".to_owned(),
            provider_id: "jmap".to_owned(),
            color_index: 0,
            sync_state: AccountSyncState::Synced,
            sent_policy_override: None,
            created_at_ms: 1,
        })
        .unwrap();

        let auth = JmapAuth::Bearer(Zeroizing::new("tok-123".to_owned()));
        let sess_url = format!("https://localhost:{port}/.well-known/jmap");
        let sess = discover_jmap_session(&db, &connector, &sess_url, &auth, Duration::from_secs(5), 100).unwrap();
        assert_eq!(sess.primary_account_id, "u1");
        assert!(sess.upload_url.contains("/jmap/upload/"));

        let ep = JmapEndpointRecord {
            account_id: "acct-jmap".to_owned(),
            session_url: sess_url,
            api_url: sess.api_url,
            download_url: sess.download_url,
            upload_url: sess.upload_url,
            primary_account_id: sess.primary_account_id,
            username: "me@jmap.invalid".to_owned(),
            updated_at_ms: 100,
        };
        let rep1 = sync_jmap_account_incremental(&db, &blobs, &connector, &ep, &auth, None, 50, Duration::from_secs(5), 101).unwrap();
        assert_eq!(rep1.messages_upserted, 1);
        assert_eq!(rep1.next_email_state.as_deref(), Some("s1"));
        let stored_e1 = db.get_message_by_id("jmap-acct-jmap-e1").unwrap().unwrap();
        assert_eq!(
            parse_jmap_message_meta(stored_e1.mime_plan_json.as_deref()),
            Some((Some("e1".to_owned()), Some("b1".to_owned())))
        );

        let cur = SyncCursorRecord {
            account_id: "acct-jmap".to_owned(),
            protocol: mail_core::domain::AccountProtocol::Jmap,
            mailbox_state: rep1.next_mailbox_state,
            email_state: rep1.next_email_state,
            last_sync_ms: 101,
            consecutive_failures: 0,
            backoff_until_ms: 0,
            last_error: None,
        };
        let rep2 = sync_jmap_account_incremental(&db, &blobs, &connector, &ep, &auth, Some(&cur), 50, Duration::from_secs(5), 102).unwrap();
        assert_eq!(rep2.messages_upserted, 1);
        assert_eq!(rep2.next_email_state.as_deref(), Some("s2"));

        let (_uuid, raw) = fetch_jmap_raw_blob(&db, &blobs, &connector, &ep, "b1", &auth, Duration::from_secs(5), 103).unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("Raw body"));
        assert_eq!(db.search_messages(Some("acct-jmap"), None, "", 10).unwrap().len(), 2);

        let _ = srv.join();
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jmap_upload_submit_and_pending_actions_replay_work_over_strict_tls() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        #[allow(deprecated)]
        let prov = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(prov)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der.into())
                .unwrap(),
        );
        let connector = StrictTlsConnector::with_custom_root_store(Arc::new(roots)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg_clone = Arc::clone(&srv_cfg);

        let srv = std::thread::spawn(move || {
            for step in 0..3 {
                let Ok((sock, _)) = listener.accept() else { break };
                let conn = ServerConnection::new(Arc::clone(&cfg_clone)).unwrap();
                let mut tls = StreamOwned::new(conn, sock);
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf);
                let body = match step {
                    0 => json!({ "blobId": "up-blob-99" }).to_string(),
                    1 => json!({
                        "methodResponses": [
                            ["Email/import", { "created": { "msg1": { "id": "sent-1" } } }, "imp"],
                            ["EmailSubmission/set", { "created": { "sub1": { "id": "sub-77" } } }, "sub"]
                        ]
                    })
                    .to_string(),
                    _ => json!({
                        "methodResponses": [
                            ["Email/set", { "updated": { "e1": null }, "destroyed": ["e2"] }, "es"]
                        ]
                    })
                    .to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        });

        let dir = std::env::temp_dir().join(format!("tmail-jmap-rw-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = MailDatabase::open_encrypted(&dir.join("mail.db"), &SecretKey::random().unwrap()).unwrap();
        db.upsert_account(&AccountRecord {
            id: "acct-jmap-rw".to_owned(),
            label: "JMAP RW".to_owned(),
            email: "me@jmap.invalid".to_owned(),
            provider_id: "jmap".to_owned(),
            color_index: 0,
            sync_state: AccountSyncState::Synced,
            sent_policy_override: None,
            created_at_ms: 1,
        })
        .unwrap();
        db.upsert_folder(&FolderRecord {
            id: "acct-jmap-rw:sent".to_owned(),
            account_id: "acct-jmap-rw".to_owned(),
            remote_name: "mb-sent".to_owned(),
            label: "Sent".to_owned(),
            kind: FolderKind::Sent,
            uid_validity: 0,
            uid_next: 1,
            highest_modseq: 0,
            unread_count: 0,
            total_count: 0,
        })
        .unwrap();
        let ep = JmapEndpointRecord {
            account_id: "acct-jmap-rw".to_owned(),
            session_url: format!("https://localhost:{port}/.well-known/jmap"),
            api_url: format!("https://localhost:{port}/jmap/api"),
            download_url: format!("https://localhost:{port}/jmap/dl/{{accountId}}/{{blobId}}"),
            upload_url: format!("https://localhost:{port}/jmap/upload/{{accountId}}"),
            primary_account_id: "u1".to_owned(),
            username: "me@jmap.invalid".to_owned(),
            updated_at_ms: 100,
        };
        let auth = JmapAuth::Bearer(Zeroizing::new("tok-rw".to_owned()));

        let sub_id = submit_jmap_raw_email(
            &db,
            &connector,
            &ep,
            &auth,
            "me@jmap.invalid",
            &["bob@example.invalid".to_owned()],
            b"From: me@jmap.invalid\r\nSubject: Hi\r\n\r\nBody",
            Duration::from_secs(5),
            200,
        )
        .unwrap();
        assert_eq!(sub_id, "sub-77");

        db.enqueue_pending_action(&mail_core::domain::PendingAction {
            id: "pa-jmap-1".to_owned(),
            account_id: "acct-jmap-rw".to_owned(),
            message_id: "jmap-acct-jmap-rw-e1".to_owned(),
            kind: PendingActionKind::MarkRead,
            payload_json: "{}".to_owned(),
            idempotency_key: "k1".to_owned(),
            attempts: 0,
            created_at_ms: 201,
        })
        .unwrap();
        db.enqueue_pending_action(&mail_core::domain::PendingAction {
            id: "pa-jmap-2".to_owned(),
            account_id: "acct-jmap-rw".to_owned(),
            message_id: "jmap-acct-jmap-rw-e2".to_owned(),
            kind: PendingActionKind::DeleteMessage,
            payload_json: "{}".to_owned(),
            idempotency_key: "k2".to_owned(),
            attempts: 0,
            created_at_ms: 202,
        })
        .unwrap();

        let replayed =
            replay_jmap_pending_actions(&db, &connector, &ep, &auth, Duration::from_secs(5), 205)
                .unwrap();
        assert_eq!(replayed, 2);
        assert!(db.list_pending_actions().unwrap().is_empty());

        let _ = srv.join();
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_jmap_session_urls_against_cross_origin_and_ssrf() {
        assert!(validate_jmap_discovered_url(
            "https://jmap.fastmail.com/.well-known/jmap",
            "https://api.fastmail.com/jmap/api/"
        )
        .is_ok());
        assert!(validate_jmap_discovered_url(
            "https://jmap.fastmail.com/.well-known/jmap",
            "https://evil.attacker.invalid/steal"
        )
        .is_err());
        assert!(validate_jmap_discovered_url(
            "https://jmap.fastmail.com/.well-known/jmap",
            "http://jmap.fastmail.com/jmap/api/"
        )
        .is_err());
        assert!(validate_jmap_discovered_url(
            "https://jmap.fastmail.com/.well-known/jmap",
            "https://169.254.169.254/latest/meta-data/"
        )
        .is_err());
        assert!(validate_jmap_discovered_url(
            "https://jmap.example.co.uk/.well-known/jmap",
            "https://attacker.co.uk/jmap/api/"
        )
        .is_err());
    }
}
