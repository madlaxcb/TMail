//! Encrypted SQLCipher 4 storage engine, contentless FTS5 (`content=''`),
//! zero-`unsafe` CJK Bigram search, and incremental background reparse cursor.

use crate::cjk_bigram_tokens;
use crate::credentials::{
    SealedSecretRecord, StoredAccountSecret, open_account_secret, open_raw_secret,
    seal_account_secret, seal_raw_secret,
};
use crate::crypto::SecretKey;
use mail_core::domain::{
    AccountEndpointRecord, AccountIdentityRecord, AccountProtocol, AccountRecord,
    AppSettingsRecord, AttachmentRecord, AuthMode, BulkSyncRunStatus, CalendarEventRecord,
    ComposeBodyMode, ContactRecord, DraftRecord, FolderRecord, FolderSyncStateRecord,
    JmapEndpointRecord, MailFilterActionKind, MailFilterRuleRecord, MessageListItem,
    MessageListQuerySpec, MessageRecord, NotificationOutboxRecord, OutboundQueueRecord,
    OutboundSendStatus, PendingAction, PendingActionKind, PgpKeyRecord, QuarantineEntry,
    RecurrenceKind, RemoteWhitelistRule, SmimeCertRecord, SpamModelStats, SpamRuleKind,
    SpamRuleRecord, SyncCursorRecord, SyncFailureRecord, TaskFilter, TaskPriority, TaskRecord,
    TaskStatus, TlsMode,
};
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::presentation::{AccountSyncState, FolderKind};
use mail_core::{EgressCategory, ScanState};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::collections::HashMap;
use std::path::Path;

const SCHEMA_SQL: &str = include_str!("schema.sql");

/// Raw encrypted blobs read read-only from a Thunderbird NSS `key4.db` SQLite file.
#[derive(Debug, Clone)]
pub struct ThunderbirdKey4Raw {
    pub global_salt: Vec<u8>,
    pub password_check_item2: Vec<u8>,
    pub private_key_rows: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Opens a Thunderbird `key4.db` file safely without interfering with a running Thunderbird instance.
/// Copies `key4.db` (plus optional `-wal` / `-shm` sidecars) to a temporary directory first so
/// Windows file locks and SQLite WAL recovery never cause `SQLITE_BUSY` or read-only failures.
pub fn read_thunderbird_key4_rows(path: &Path) -> Result<ThunderbirdKey4Raw, String> {
    let src_meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("stat Thunderbird key4.db `{}` failed: {e}", path.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err("Refusing to read symlink or non-regular key4.db".to_owned());
    }
    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let mut rand_hex = String::with_capacity(32);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(rand_hex, "{b:02x}");
    }
    let tmp_dir = std::env::temp_dir().join(format!("tmail-tb-k4-{rand_hex}"));
    {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&tmp_dir)
            .map_err(|e| format!("create private temp dir for key4.db copy failed: {e}"))?;
    }
    let tmp_db = tmp_dir.join("key4.db");
    let copy_res = std::fs::copy(path, &tmp_db);
    if let Err(e) = copy_res {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "copy Thunderbird key4.db `{}` failed: {e}",
            path.display()
        ));
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar_src = std::path::PathBuf::from(format!("{}{}", path.display(), suffix));
        if std::fs::symlink_metadata(&sidecar_src)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        {
            let sidecar_dst = tmp_dir.join(format!("key4.db{suffix}"));
            let _ = std::fs::copy(&sidecar_src, sidecar_dst);
        }
    }

    let read_res = (|| -> Result<ThunderbirdKey4Raw, String> {
        let conn = Connection::open_with_flags(
            &tmp_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .or_else(|_| {
            Connection::open_with_flags(
                &tmp_db,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        })
        .map_err(|e| format!("open copied Thunderbird key4.db failed: {e}"))?;

        let (global_salt, password_check_item2): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT item1, item2 FROM metadata WHERE id = 'password'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|e| format!("read key4.db metadata(password) failed: {e}"))?;

        let mut stmt = conn
            .prepare("SELECT a11, a102 FROM nssPrivate WHERE a11 IS NOT NULL")
            .map_err(|e| format!("prepare key4.db nssPrivate failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let a11: Vec<u8> = row.get(0)?;
                let a102: Vec<u8> = row.get::<_, Option<Vec<u8>>>(1)?.unwrap_or_default();
                Ok((a11, a102))
            })
            .map_err(|e| format!("query key4.db nssPrivate failed: {e}"))?;
        let mut private_key_rows = Vec::new();
        for item in rows {
            private_key_rows.push(item.map_err(|e| format!("row nssPrivate: {e}"))?);
        }

        Ok(ThunderbirdKey4Raw {
            global_salt,
            password_check_item2,
            private_key_rows,
        })
    })();

    let _ = std::fs::remove_dir_all(&tmp_dir);
    read_res
}

const MESSAGE_SELECT_COLS: &str = "m.id, m.account_id, m.folder_id, m.uid, m.gm_msgid, m.gm_thrid,
    m.message_id, m.in_reply_to, m.references_header, m.thread_id,
    m.subject, m.sender_name, m.sender_address, m.recipients_json,
    m.date_epoch_ms, m.time_label, m.date_group, m.preview, m.tags_json,
    m.spf_pass, m.dkim_pass, m.dmarc_pass, m.unread, m.starred,
    m.has_attachments, m.phishing_warning, m.scan_state,
    m.mime_plan_version, m.mime_plan_json, m.raw_blob_uuid, m.reparse_version";

/// Blob UUIDs and row counts cleaned when deleting an account permanently.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeletedAccountBlobs {
    pub raw_mail_uuids: Vec<String>,
    pub attachment_uuids: Vec<String>,
    pub draft_uuids: Vec<String>,
    pub deleted_messages: usize,
}

/// Blob `(account_id, uuid)` pairs and row counts cleaned when permanently purging messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeletedMessageBlobs {
    pub purged_messages: usize,
    pub purged_message_ids: Vec<String>,
    pub raw_mail_uuids: Vec<(String, String)>,
    pub attachment_uuids: Vec<(String, String)>,
}

/// One parsed message metadata payload prepared outside the SQL write lock for micro-batch ingest.
#[derive(Debug, Clone)]
pub struct SyncedMessageWrite {
    pub msg: MessageRecord,
    pub preview_body: String,
    pub attachments: Vec<AttachmentRecord>,
}

/// Outcome of reconciling remote `(uid, seen, flagged)` against local cached messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlagReconcileResult {
    pub missing_uids: Vec<u32>,
    pub flags_updated: usize,
}

fn map_sync_failure_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SyncFailureRecord> {
    Ok(SyncFailureRecord {
        id: row.get(0)?,
        account_id: row.get(1)?,
        folder_id: row.get(2)?,
        uid: row.get::<_, Option<i64>>(3)?.map(|v| v as u32),
        error_kind: row.get(4)?,
        attempts: row.get::<_, i64>(5)? as u32,
        next_retry_at_ms: row.get(6)?,
        last_error: row.get(7)?,
    })
}

fn extract_sender_domain(sender_address: &str) -> Option<String> {
    let (_, d) = sender_address.rsplit_once('@')?;
    let dom = d.trim().to_ascii_lowercase();
    if dom.is_empty() { None } else { Some(dom) }
}

/// SQLCipher-encrypted database handle verifying `FTS5` and `cipher_compatibility = 4`.
pub struct MailDatabase {
    conn: Connection,
}

impl MailDatabase {
    /// Opens (or creates) a SQLCipher 4 database and verifies `SQLITE_ENABLE_FTS5`.
    pub fn open_encrypted(path: &Path, db_key: &SecretKey) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create db dir {} failed: {e}", parent.display()))?;
        }

        let conn =
            Connection::open(path).map_err(|e| format!("open db {} failed: {e}", path.display()))?;
        let hex_key = db_key.to_hex_zeroizing();
        let pragma_key =
            zeroize::Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex_key.as_str()));
        conn.execute_batch(&pragma_key)
            .map_err(|e| format!("apply SQLCipher key failed: {e}"))?;
        drop(pragma_key);
        drop(hex_key);

        conn.execute_batch(
            "PRAGMA cipher_compatibility = 4;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;",
        )
        .map_err(|e| format!("SQLCipher pragmas/verify failed (wrong key?): {e}"))?;

        let cipher_ver: Option<String> = conn
            .query_row("PRAGMA cipher_version;", [], |row| row.get(0))
            .optional()
            .map_err(|e| format!("query cipher_version failed: {e}"))?;
        if cipher_ver.as_deref().unwrap_or("").is_empty() {
            return Err("SQLCipher cipher_version is empty; encryption not active".to_owned());
        }

        let has_fts5 = Self::check_compile_option(&conn, "ENABLE_FTS5")?;
        if !has_fts5 {
            return Err("SQLite build missing SQLITE_ENABLE_FTS5".to_owned());
        }

        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("apply storage schema failed: {e}"))?;
        Self::ensure_attachment_audit_columns(&conn)?;
        Self::ensure_jmap_upload_url_column(&conn)?;

        let db = Self { conn };
        if !db.has_app_flag("sender_domains_v1_ready").unwrap_or(false) {
            let has_any_msg: Option<i64> = db
                .conn
                .query_row("SELECT 1 FROM messages LIMIT 1", [], |r| r.get(0))
                .optional()
                .unwrap_or(Some(1));
            if has_any_msg.is_none() {
                let _ = db.set_app_flag("sender_domains_v1_ready");
            }
        }
        Ok(db)
    }

    fn ensure_attachment_audit_columns(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(attachments);")
            .map_err(|e| format!("prepare attachments table_info: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("query attachments table_info: {e}"))?;
        let mut existing = std::collections::HashSet::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("next attachments table_info: {e}"))?
        {
            let col_name: String = row
                .get(1)
                .map_err(|e| format!("read column name: {e}"))?;
            existing.insert(col_name);
        }
        drop(rows);
        drop(stmt);

        for (col, ddl_type) in [
            ("scan_engine", "TEXT"),
            ("scan_signature_version", "TEXT"),
            ("scan_threat_name", "TEXT"),
            ("scan_detail", "TEXT"),
            ("scanned_at_ms", "INTEGER"),
        ] {
            if !existing.contains(col) {
                conn.execute_batch(&format!(
                    "ALTER TABLE attachments ADD COLUMN {col} {ddl_type};"
                ))
                .map_err(|e| format!("migrate attachments.{col} failed: {e}"))?;
            }
        }
        Ok(())
    }

    fn ensure_jmap_upload_url_column(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(jmap_endpoints);")
            .map_err(|e| format!("prepare jmap_endpoints table_info: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("query jmap_endpoints table_info: {e}"))?;
        let mut has_upload_url = false;
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("next jmap_endpoints table_info: {e}"))?
        {
            let col_name: String = row
                .get(1)
                .map_err(|e| format!("read jmap column name: {e}"))?;
            if col_name == "upload_url" {
                has_upload_url = true;
                break;
            }
        }
        drop(rows);
        drop(stmt);
        if !has_upload_url {
            conn.execute_batch(
                "ALTER TABLE jmap_endpoints ADD COLUMN upload_url TEXT NOT NULL DEFAULT '';",
            )
            .map_err(|e| format!("migrate jmap_endpoints.upload_url failed: {e}"))?;
        }
        Ok(())
    }

    fn check_compile_option(conn: &Connection, option: &str) -> Result<bool, String> {
        let mut stmt = conn
            .prepare("PRAGMA compile_options;")
            .map_err(|e| format!("prepare compile_options: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("query compile_options: {e}"))?;
        while let Some(row) = rows.next().map_err(|e| format!("row compile_options: {e}"))? {
            let val: String = row.get(0).map_err(|e| format!("read compile_options: {e}"))?;
            if val.eq_ignore_ascii_case(option) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn upsert_account(&self, acct: &AccountRecord) -> Result<(), String> {
        let sync = sync_state_str(acct.sync_state);
        self.conn
            .execute(
                "INSERT INTO accounts (id, label, email, provider_id, color_index, sent_policy_override, sync_state, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                   label=excluded.label, email=excluded.email, provider_id=excluded.provider_id,
                   color_index=excluded.color_index, sent_policy_override=excluded.sent_policy_override,
                   sync_state=excluded.sync_state",
                params![
                    acct.id,
                    acct.label,
                    acct.email,
                    acct.provider_id,
                    i64::from(acct.color_index),
                    acct.sent_policy_override,
                    sync,
                    acct.created_at_ms
                ],
            )
            .map_err(|e| format!("upsert account failed: {e}"))?;
        Ok(())
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, label, email, provider_id, color_index, sent_policy_override, sync_state, created_at_ms
                 FROM accounts ORDER BY created_at_ms ASC, id ASC",
            )
            .map_err(|e| format!("prepare list_accounts: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let sync_raw: String = row.get(6)?;
                Ok(AccountRecord {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    email: row.get(2)?,
                    provider_id: row.get(3)?,
                    color_index: row.get::<_, i64>(4)? as u16,
                    sent_policy_override: row.get(5)?,
                    sync_state: parse_sync_state(&sync_raw),
                    created_at_ms: row.get(7)?,
                })
            })
            .map_err(|e| format!("query list_accounts: {e}"))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_accounts: {e}"))?);
        }
        Ok(out)
    }

    pub fn upsert_folder(&self, folder: &FolderRecord) -> Result<(), String> {
        let kind = folder_kind_str(folder.kind);
        self.conn
            .execute(
                "INSERT INTO folders (id, account_id, remote_name, label, kind, uid_validity, uid_next, highest_modseq, unread_count, total_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                   remote_name=excluded.remote_name, label=excluded.label, kind=excluded.kind,
                   uid_validity=excluded.uid_validity, uid_next=excluded.uid_next,
                   highest_modseq=excluded.highest_modseq, unread_count=excluded.unread_count,
                   total_count=excluded.total_count",
                params![
                    folder.id,
                    folder.account_id,
                    folder.remote_name,
                    folder.label,
                    kind,
                    i64::from(folder.uid_validity),
                    i64::from(folder.uid_next),
                    folder.highest_modseq as i64,
                    i64::from(folder.unread_count),
                    i64::from(folder.total_count),
                ],
            )
            .map_err(|e| format!("upsert folder failed: {e}"))?;
        Ok(())
    }

    pub fn list_folders(&self, account_id: Option<&str>) -> Result<Vec<FolderRecord>, String> {
        let sql = match account_id {
            Some(_) => {
                "SELECT id, account_id, remote_name, label, kind, uid_validity, uid_next, highest_modseq, unread_count, total_count
                 FROM folders WHERE account_id = ?1 ORDER BY id ASC"
            }
            None => {
                "SELECT id, account_id, remote_name, label, kind, uid_validity, uid_next, highest_modseq, unread_count, total_count
                 FROM folders ORDER BY id ASC"
            }
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("prepare list_folders: {e}"))?;
        let mapper = |row: &rusqlite::Row<'_>| -> rusqlite::Result<FolderRecord> {
            let kind_raw: String = row.get(4)?;
            Ok(FolderRecord {
                id: row.get(0)?,
                account_id: row.get(1)?,
                remote_name: row.get(2)?,
                label: row.get(3)?,
                kind: parse_folder_kind(&kind_raw),
                uid_validity: row.get::<_, i64>(5)? as u32,
                uid_next: row.get::<_, i64>(6)? as u32,
                highest_modseq: row.get::<_, i64>(7)? as u64,
                unread_count: row.get::<_, i64>(8)? as u32,
                total_count: row.get::<_, i64>(9)? as u32,
            })
        };
        let rows = match account_id {
            Some(a) => stmt.query_map(params![a], mapper),
            None => stmt.query_map([], mapper),
        }
        .map_err(|e| format!("query list_folders: {e}"))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_folders: {e}"))?);
        }
        out.sort_by(|a, b| {
            let rank = |k: FolderKind| -> u8 {
                match k {
                    FolderKind::Inbox => 0,
                    FolderKind::Starred => 1,
                    FolderKind::Sent => 2,
                    FolderKind::Drafts => 3,
                    FolderKind::Archive => 4,
                    FolderKind::Spam => 5,
                    FolderKind::Trash => 6,
                    FolderKind::Custom => 7,
                }
            };
            rank(a.kind)
                .cmp(&rank(b.kind))
                .then_with(|| a.label.to_ascii_lowercase().cmp(&b.label.to_ascii_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Inserts or replaces a message and indexes its tokenized CJK/ASCII terms into contentless FTS5.
    pub fn has_message_id_in_account(
        &self,
        account_id: &str,
        message_id: &str,
    ) -> Result<bool, String> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM messages WHERE account_id = ?1 AND message_id = ?2 LIMIT 1",
                params![account_id, message_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("has_message_id_in_account failed: {e}"))?;
        Ok(found.is_some())
    }

    pub fn upsert_message(&self, msg: &MessageRecord, body_plain: &str) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin tx failed: {e}"))?;
        Self::upsert_message_on_tx(&tx, msg, body_plain)?;
        tx.commit().map_err(|e| format!("commit message tx failed: {e}"))?;
        Ok(())
    }

    /// Inserts or replaces multiple messages inside a single SQLCipher transaction.
    pub fn upsert_messages_batch(&self, items: &[(MessageRecord, &str)]) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin batch tx failed: {e}"))?;
        for (msg, body_plain) in items {
            Self::upsert_message_on_tx(&tx, msg, body_plain)?;
        }
        tx.commit().map_err(|e| format!("commit batch tx failed: {e}"))?;
        Ok(())
    }

    fn upsert_message_on_tx(
        tx: &rusqlite::Transaction<'_>,
        msg: &MessageRecord,
        body_plain: &str,
    ) -> Result<(), String> {
        let existing_rowid: Option<i64> = tx
            .query_row(
                "SELECT rowid FROM messages WHERE id = ?1",
                params![msg.id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("lookup msg rowid failed: {e}"))?;
        if let Some(rowid) = existing_rowid {
            tx.execute("DELETE FROM messages_fts WHERE rowid = ?1", params![rowid])
                .map_err(|e| format!("delete old fts entry failed: {e}"))?;
        }

        let scan_str = msg.scan_state.map(scan_state_str);
        tx.execute(
            "INSERT INTO messages (
                id, account_id, folder_id, uid, gm_msgid, gm_thrid,
                message_id, in_reply_to, references_header, thread_id,
                subject, sender_name, sender_address, recipients_json,
                date_epoch_ms, time_label, date_group, preview, tags_json,
                spf_pass, dkim_pass, dmarc_pass, unread, starred,
                has_attachments, phishing_warning, scan_state,
                mime_plan_version, mime_plan_json, raw_blob_uuid, reparse_version
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19,
                ?20, ?21, ?22, ?23, ?24,
                ?25, ?26, ?27,
                ?28, ?29, ?30, ?31
             )
             ON CONFLICT(id) DO UPDATE SET
                account_id=excluded.account_id, folder_id=excluded.folder_id,
                uid=excluded.uid, gm_msgid=excluded.gm_msgid, gm_thrid=excluded.gm_thrid,
                message_id=excluded.message_id, in_reply_to=excluded.in_reply_to,
                references_header=excluded.references_header, thread_id=excluded.thread_id,
                subject=excluded.subject, sender_name=excluded.sender_name,
                sender_address=excluded.sender_address, recipients_json=excluded.recipients_json,
                date_epoch_ms=excluded.date_epoch_ms, time_label=excluded.time_label,
                date_group=excluded.date_group, preview=excluded.preview, tags_json=excluded.tags_json,
                spf_pass=excluded.spf_pass, dkim_pass=excluded.dkim_pass, dmarc_pass=excluded.dmarc_pass,
                unread=excluded.unread, starred=excluded.starred,
                has_attachments=excluded.has_attachments, phishing_warning=excluded.phishing_warning,
                scan_state=excluded.scan_state, mime_plan_version=excluded.mime_plan_version,
                mime_plan_json=excluded.mime_plan_json, raw_blob_uuid=excluded.raw_blob_uuid,
                reparse_version=excluded.reparse_version",
            params![
                msg.id,
                msg.account_id,
                msg.folder_id,
                msg.uid.map(i64::from),
                msg.gm_msgid.map(|v| v as i64),
                msg.gm_thrid.map(|v| v as i64),
                msg.message_id,
                msg.in_reply_to,
                msg.references_header,
                msg.thread_id,
                msg.subject,
                msg.sender_name,
                msg.sender_address,
                msg.recipients_json,
                msg.date_epoch_ms,
                msg.time_label,
                msg.date_group,
                msg.preview,
                msg.tags_json,
                i64::from(msg.spf_pass),
                i64::from(msg.dkim_pass),
                i64::from(msg.dmarc_pass),
                i64::from(msg.unread),
                i64::from(msg.starred),
                i64::from(msg.has_attachments),
                i64::from(msg.phishing_warning),
                scan_str,
                i64::from(msg.mime_plan_version),
                msg.mime_plan_json,
                msg.raw_blob_uuid,
                i64::from(msg.reparse_version),
            ],
        )
        .map_err(|e| format!("upsert message failed: {e}"))?;

        let rowid: i64 = tx
            .query_row(
                "SELECT rowid FROM messages WHERE id = ?1",
                params![msg.id],
                |r| r.get(0),
            )
            .map_err(|e| format!("fetch msg rowid failed: {e}"))?;

        if let Some(domain) = extract_sender_domain(&msg.sender_address) {
            tx.execute(
                "INSERT OR IGNORE INTO account_sender_domains (account_id, domain)
                 VALUES (?1, ?2)",
                params![msg.account_id, domain],
            )
            .map_err(|e| format!("insert account_sender_domains failed: {e}"))?;
        }

        let subj_tok = cjk_bigram_tokens(&msg.subject).join(" ");
        let sender_tok = cjk_bigram_tokens(&format!("{} {}", msg.sender_name, msg.sender_address)).join(" ");
        let body_tok = cjk_bigram_tokens(body_plain).join(" ");
        tx.execute(
            "INSERT INTO messages_fts (rowid, subject_tokens, sender_tokens, body_tokens)
             VALUES (?1, ?2, ?3, ?4)",
            params![rowid, subj_tok, sender_tok, body_tok],
        )
        .map_err(|e| format!("insert contentless fts failed: {e}"))?;
        Ok(())
    }

    pub fn delete_message(&self, message_id: &str) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin delete tx failed: {e}"))?;
        let rowid: Option<i64> = tx
            .query_row(
                "SELECT rowid FROM messages WHERE id = ?1",
                params![message_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("find delete rowid failed: {e}"))?;
        if let Some(id) = rowid {
            tx.execute("DELETE FROM messages_fts WHERE rowid = ?1", params![id])
                .map_err(|e| format!("delete fts row failed: {e}"))?;
            tx.execute("DELETE FROM messages WHERE rowid = ?1", params![id])
                .map_err(|e| format!("delete message failed: {e}"))?;
        }
        tx.commit().map_err(|e| format!("commit delete failed: {e}"))?;
        Ok(())
    }

    /// Transactionally purges specific messages along with their contentless FTS5 rows
    /// and cascaded attachment records, returning encrypted blob UUIDs to unlink from disk.
    pub fn purge_messages_permanently(
        &self,
        message_ids: &[String],
    ) -> Result<DeletedMessageBlobs, String> {
        if message_ids.is_empty() {
            return Ok(DeletedMessageBlobs::default());
        }
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin purge_messages tx failed: {e}"))?;
        let mut result = DeletedMessageBlobs::default();
        let mut seen = std::collections::HashSet::new();
        let mut affected_folders = std::collections::HashSet::new();
        for msg_id in message_ids {
            if !seen.insert(msg_id.as_str()) {
                continue;
            }
            let found: Option<(i64, String, String, Option<String>)> = tx
                .query_row(
                    "SELECT rowid, account_id, folder_id, raw_blob_uuid FROM messages WHERE id = ?1",
                    params![msg_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(|e| format!("lookup purge message failed: {e}"))?;
            let Some((rowid, acct_id, folder_id, raw_uuid)) = found else {
                continue;
            };
            affected_folders.insert(folder_id);
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT blob_uuid FROM attachments WHERE message_id = ?1 AND blob_uuid IS NOT NULL",
                    )
                    .map_err(|e| format!("prepare purge attachment blobs: {e}"))?;
                let rows = stmt
                    .query_map(params![msg_id], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("query purge attachment blobs: {e}"))?;
                for item in rows {
                    result.attachment_uuids.push((
                        acct_id.clone(),
                        item.map_err(|e| format!("row purge attachment blob: {e}"))?,
                    ));
                }
            }
            if let Some(u) = raw_uuid {
                result.raw_mail_uuids.push((acct_id, u));
            }
            tx.execute("DELETE FROM messages_fts WHERE rowid = ?1", params![rowid])
                .map_err(|e| format!("delete purge fts row failed: {e}"))?;
            tx.execute("DELETE FROM messages WHERE rowid = ?1", params![rowid])
                .map_err(|e| format!("delete purge message failed: {e}"))?;
            result.purged_message_ids.push(msg_id.clone());
            result.purged_messages += 1;
        }
        for fid in affected_folders {
            tx.execute(
                "UPDATE folders SET
                    total_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1),
                    unread_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1 AND unread = 1)
                 WHERE id = ?1",
                params![fid],
            )
            .map_err(|e| format!("recompute folder counts during purge failed: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("commit purge_messages tx failed: {e}"))?;
        Ok(result)
    }

    /// Returns all currently live message IDs for orphan cache reconciliation.
    pub fn list_all_message_ids(&self) -> Result<std::collections::HashSet<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM messages")
            .map_err(|e| format!("prepare list_all_message_ids: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query list_all_message_ids: {e}"))?;
        let mut set = std::collections::HashSet::new();
        for row in rows {
            set.insert(row.map_err(|e| format!("row list_all_message_ids: {e}"))?);
        }
        Ok(set)
    }

    /// Permanently empties all messages in Trash or Spam (by legacy id or `FolderKind`).
    pub fn purge_folder_messages(
        &self,
        account_id: Option<&str>,
        folder_id: &str,
    ) -> Result<DeletedMessageBlobs, String> {
        let clean = folder_id.trim().to_ascii_lowercase();
        let kind_allowed = if clean == "trash" || clean == "spam" {
            true
        } else if let Some(folder) = self.get_folder(folder_id)? {
            matches!(folder.kind, FolderKind::Trash | FolderKind::Spam)
        } else {
            false
        };
        if !kind_allowed {
            return Err(format!(
                "Permanent folder purge is restricted to Trash or Spam (refused `{folder_id}`)"
            ));
        }
        let ids: Vec<String> = if let Some(aid) = account_id {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM messages WHERE lower(folder_id) = ?1 AND account_id = ?2")
                .map_err(|e| format!("prepare folder purge ids: {e}"))?;
            let rows = stmt
                .query_map(params![clean, aid], |r| r.get::<_, String>(0))
                .map_err(|e| format!("query folder purge ids: {e}"))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("collect folder purge ids: {e}"))?
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM messages WHERE lower(folder_id) = ?1")
                .map_err(|e| format!("prepare folder purge ids: {e}"))?;
            let rows = stmt
                .query_map(params![clean], |r| r.get::<_, String>(0))
                .map_err(|e| format!("query folder purge ids: {e}"))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("collect folder purge ids: {e}"))?
        };
        self.purge_messages_permanently(&ids)
    }

    /// Resolves the canonical folder ID for `(account_id, kind)` so multi-account
    /// Archive / Trash / Spam / Inbox operations never hardcode literal `"archive"` / `"trash"`.
    pub fn resolve_account_folder_id_by_kind(
        &self,
        account_id: &str,
        kind: FolderKind,
    ) -> Result<Option<String>, String> {
        let kind_s = folder_kind_str(kind);
        let found = self
            .conn
            .query_row(
                "SELECT id FROM folders WHERE account_id = ?1 AND kind = ?2 ORDER BY id ASC LIMIT 1",
                params![account_id, kind_s],
                |r| r.get::<_, String>(0),
            )
            .ok();
        Ok(found)
    }

    /// Deletes queued move/delete pending actions for a message (used by Undo Move).
    pub fn cancel_pending_move_actions(&self, message_id: &str) -> Result<usize, String> {
        let changed = self
            .conn
            .execute(
                "DELETE FROM pending_actions WHERE message_id = ?1 AND kind IN ('MoveFolder', 'DeleteMessage')",
                params![message_id],
            )
            .map_err(|e| format!("cancel pending move actions failed: {e}"))?;
        Ok(changed)
    }

    /// Creates a user-defined custom local folder (`FolderKind::Custom`) for an account.
    pub fn create_custom_folder(
        &self,
        account_id: &str,
        label: &str,
    ) -> Result<FolderRecord, String> {
        let clean = label.trim();
        if clean.is_empty() {
            return Err("Custom folder name cannot be empty".to_owned());
        }
        if clean.chars().count() > 40 {
            return Err("Custom folder name must be at most 40 characters".to_owned());
        }
        let slug: String = clean
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(16)
            .collect::<String>()
            .to_ascii_lowercase();
        let mut rnd = [0u8; 4];
        getrandom::fill(&mut rnd).map_err(|e| format!("custom folder RNG failed: {e}"))?;
        let suffix: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let id = if slug.is_empty() {
            format!("custom-{suffix}")
        } else {
            format!("custom-{slug}-{suffix}")
        };
        let rec = FolderRecord {
            id,
            account_id: account_id.to_owned(),
            remote_name: clean.to_owned(),
            label: clean.to_owned(),
            kind: FolderKind::Custom,
            uid_validity: 0,
            uid_next: 1,
            highest_modseq: 0,
            unread_count: 0,
            total_count: 0,
        };
        self.upsert_folder(&rec)?;
        Ok(rec)
    }

    /// Safely deletes a `FolderKind::Custom` folder by migrating all its messages to `archive`
    /// in the same transaction. Built-in system folders are protected from deletion.
    pub fn delete_custom_folder(&self, folder_id: &str) -> Result<usize, String> {
        let lower = folder_id.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "inbox" | "starred" | "sent" | "drafts" | "archive" | "spam" | "trash"
        ) {
            return Err(format!("System folder `{folder_id}` cannot be deleted"));
        }
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin delete_custom_folder tx: {e}"))?;
        let folder_meta: Option<(String, String)> = tx
            .query_row(
                "SELECT kind, account_id FROM folders WHERE id = ?1",
                params![folder_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("lookup folder kind failed: {e}"))?;
        let Some((kind_str, account_id)) = folder_meta else {
            return Err(format!("Custom folder `{folder_id}` was not found"));
        };
        if !kind_str.eq_ignore_ascii_case("custom") {
            return Err(format!("Built-in folder `{folder_id}` cannot be deleted"));
        }
        tx.execute(
            "INSERT OR IGNORE INTO folders
                (id, account_id, remote_name, label, kind, uid_validity, uid_next, highest_modseq, unread_count, total_count)
             VALUES ('archive', ?1, 'Archive', 'Archive', 'Archive', 0, 1, 0, 0, 0)",
            params![account_id],
        )
        .map_err(|e| format!("ensure archive folder failed: {e}"))?;
        let moved = tx
            .execute(
                "UPDATE messages SET folder_id = 'archive' WHERE folder_id = ?1",
                params![folder_id],
            )
            .map_err(|e| format!("migrate custom folder messages failed: {e}"))?;
        tx.execute(
            "UPDATE folders SET
                total_count = (SELECT COUNT(*) FROM messages WHERE folder_id = 'archive'),
                unread_count = (SELECT COUNT(*) FROM messages WHERE folder_id = 'archive' AND unread = 1)
             WHERE id = 'archive'",
            [],
        )
        .map_err(|e| format!("recompute archive counts failed: {e}"))?;
        tx.execute("DELETE FROM folders WHERE id = ?1", params![folder_id])
            .map_err(|e| format!("delete custom folder failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit delete_custom_folder tx: {e}"))?;
        Ok(moved)
    }

    pub fn upsert_attachments(&self, atts: &[AttachmentRecord]) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin att tx failed: {e}"))?;
        for att in atts {
            tx.execute(
                "INSERT INTO attachments (
                     id, message_id, part_id, filename, mime_type, size_bytes,
                     has_bidi_override, scan_state, blob_uuid, sha256_hex, quarantined,
                     scan_engine, scan_signature_version, scan_threat_name, scan_detail, scanned_at_ms
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT(id) DO UPDATE SET
                   scan_state=excluded.scan_state, blob_uuid=excluded.blob_uuid,
                   sha256_hex=excluded.sha256_hex, quarantined=excluded.quarantined,
                   scan_engine=COALESCE(excluded.scan_engine, attachments.scan_engine),
                   scan_signature_version=COALESCE(excluded.scan_signature_version, attachments.scan_signature_version),
                   scan_threat_name=COALESCE(excluded.scan_threat_name, attachments.scan_threat_name),
                   scan_detail=COALESCE(excluded.scan_detail, attachments.scan_detail),
                   scanned_at_ms=COALESCE(excluded.scanned_at_ms, attachments.scanned_at_ms)",
                params![
                    att.id,
                    att.message_id,
                    att.part_id,
                    att.filename,
                    att.mime_type,
                    att.size_bytes as i64,
                    i64::from(att.has_bidi_override),
                    scan_state_str(att.scan_state),
                    att.blob_uuid,
                    att.sha256_hex,
                    i64::from(att.quarantined),
                    att.scan_engine,
                    att.scan_signature_version,
                    att.scan_threat_name,
                    att.scan_detail,
                    att.scanned_at_ms,
                ],
            )
            .map_err(|e| format!("upsert attachment failed: {e}"))?;
        }
        tx.commit().map_err(|e| format!("commit att tx failed: {e}"))?;
        Ok(())
    }

    /// Persists attachment metadata extracted by sandboxed `content-worker` Stage 1
    /// when IMAP `BODYSTRUCTURE` did not already populate rows for `message_id`.
    pub fn upsert_worker_attachments(
        &self,
        message_id: &str,
        metas: &[mail_core::ipc::AttachmentMeta],
    ) -> Result<usize, String> {
        if metas.is_empty() {
            return Ok(0);
        }
        let existing_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM attachments WHERE message_id = ?1",
                params![message_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("count attachments failed: {e}"))?;
        if existing_count > 0 {
            return Ok(0);
        }

        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin worker att tx failed: {e}"))?;
        let mut inserted = 0usize;
        for meta in metas {
            let att_id = format!("{message_id}-{}", meta.part_id);
            let rows = tx
                .execute(
                    "INSERT INTO attachments (
                         id, message_id, part_id, filename, mime_type, size_bytes,
                         has_bidi_override, scan_state, blob_uuid, sha256_hex, quarantined,
                         scan_engine, scan_signature_version, scan_threat_name, scan_detail, scanned_at_ms
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, 0, ?9, NULL, NULL, ?10, NULL)
                     ON CONFLICT(id) DO NOTHING",
                    params![
                        att_id,
                        message_id,
                        meta.part_id,
                        meta.filename,
                        meta.mime_type,
                        meta.size_bytes as i64,
                        i64::from(meta.has_bidi_override),
                        scan_state_str(meta.scan_state),
                        meta.scan_engine,
                        meta.scan_detail,
                    ],
                )
                .map_err(|e| format!("insert worker attachment failed: {e}"))?;
            inserted += rows;
        }
        tx.execute(
            "UPDATE messages SET has_attachments = 1 WHERE id = ?1",
            params![message_id],
        )
        .map_err(|e| format!("update message has_attachments failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit worker att tx failed: {e}"))?;
        Ok(inserted)
    }

    pub fn list_attachments(&self, message_id: &str) -> Result<Vec<AttachmentRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, message_id, part_id, filename, mime_type, size_bytes,
                        has_bidi_override, scan_state, blob_uuid, sha256_hex, quarantined,
                        scan_engine, scan_signature_version, scan_threat_name, scan_detail, scanned_at_ms
                 FROM attachments WHERE message_id = ?1 ORDER BY part_id ASC",
            )
            .map_err(|e| format!("prepare list_attachments: {e}"))?;
        let rows = stmt
            .query_map(params![message_id], |row| {
                let st_raw: String = row.get(7)?;
                Ok(AttachmentRecord {
                    id: row.get(0)?,
                    message_id: row.get(1)?,
                    part_id: row.get(2)?,
                    filename: row.get(3)?,
                    mime_type: row.get(4)?,
                    size_bytes: row.get::<_, i64>(5)? as u64,
                    has_bidi_override: row.get::<_, i64>(6)? != 0,
                    scan_state: parse_scan_state(&st_raw),
                    blob_uuid: row.get(8)?,
                    sha256_hex: row.get(9)?,
                    quarantined: row.get::<_, i64>(10)? != 0,
                    scan_engine: row.get(11)?,
                    scan_signature_version: row.get(12)?,
                    scan_threat_name: row.get(13)?,
                    scan_detail: row.get(14)?,
                    scanned_at_ms: row.get(15)?,
                })
            })
            .map_err(|e| format!("query list_attachments: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_attachments: {e}"))?);
        }
        Ok(out)
    }

    /// Updates scan verdict + audit trail for a single attachment and recomputes
    /// the parent message's worst-case `scan_state`.
    #[allow(clippy::too_many_arguments)]
    pub fn update_attachment_scan_result(
        &self,
        attachment_id: &str,
        scan_state: ScanState,
        quarantined: bool,
        blob_uuid: Option<&str>,
        sha256_hex: Option<&str>,
        scan_engine: Option<&str>,
        scan_signature_version: Option<&str>,
        scan_threat_name: Option<&str>,
        scan_detail: Option<&str>,
        scanned_at_ms: i64,
    ) -> Result<(), String> {
        let msg_id: String = self
            .conn
            .query_row(
                "SELECT message_id FROM attachments WHERE id = ?1",
                params![attachment_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("lookup attachment message_id: {e}"))?;

        self.conn
            .execute(
                "UPDATE attachments SET
                    scan_state = ?2,
                    quarantined = ?3,
                    blob_uuid = COALESCE(?4, blob_uuid),
                    sha256_hex = COALESCE(?5, sha256_hex),
                    scan_engine = ?6,
                    scan_signature_version = ?7,
                    scan_threat_name = ?8,
                    scan_detail = ?9,
                    scanned_at_ms = ?10
                 WHERE id = ?1",
                params![
                    attachment_id,
                    scan_state_str(scan_state),
                    i64::from(quarantined),
                    blob_uuid,
                    sha256_hex,
                    scan_engine,
                    scan_signature_version,
                    scan_threat_name,
                    scan_detail,
                    scanned_at_ms,
                ],
            )
            .map_err(|e| format!("update_attachment_scan_result failed: {e}"))?;

        self.refresh_message_scan_summary(&msg_id)
    }

    /// Persists a freshly extracted attachment blob UUID, real SHA-256, size,
    /// and optionally upgrades a generic fallback filename (e.g. `attachment.bin`).
    pub fn update_attachment_blob_and_meta(
        &self,
        attachment_id: &str,
        blob_uuid: &str,
        sha256_hex: &str,
        size_bytes: u64,
        upgraded_filename: Option<&str>,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE attachments SET
                    blob_uuid = ?2,
                    sha256_hex = ?3,
                    size_bytes = ?4,
                    filename = COALESCE(?5, filename)
                 WHERE id = ?1",
                params![
                    attachment_id,
                    blob_uuid,
                    sha256_hex,
                    size_bytes as i64,
                    upgraded_filename,
                ],
            )
            .map_err(|e| format!("update_attachment_blob_and_meta failed: {e}"))?;
        Ok(())
    }

    fn refresh_message_scan_summary(&self, message_id: &str) -> Result<(), String> {
        let atts = self.list_attachments(message_id)?;
        let summary = if atts.is_empty() {
            None
        } else {
            let mut worst = ScanState::EngineVerifiedNoDetection;
            let mut worst_rank = 0u8;
            for a in &atts {
                let rank = scan_severity_rank(a.scan_state);
                if rank > worst_rank {
                    worst_rank = rank;
                    worst = a.scan_state;
                }
            }
            Some(scan_state_str(worst))
        };
        self.conn
            .execute(
                "UPDATE messages SET scan_state = ?2 WHERE id = ?1",
                params![message_id, summary],
            )
            .map_err(|e| format!("refresh message scan_state failed: {e}"))?;
        Ok(())
    }

    /// Lists all quarantined or infected attachments across messages for Security Center.
    pub fn list_quarantined_attachments(&self) -> Result<Vec<QuarantineEntry>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT a.id, a.message_id, m.account_id, m.subject, m.sender_address,
                        a.filename, a.mime_type, a.size_bytes, a.sha256_hex,
                        a.scan_threat_name, a.scan_engine, a.scan_detail, a.scanned_at_ms, a.blob_uuid
                 FROM attachments a
                 JOIN messages m ON m.id = a.message_id
                 WHERE a.quarantined = 1 OR a.scan_state = 'Infected'
                 ORDER BY COALESCE(a.scanned_at_ms, m.date_epoch_ms) DESC, a.id ASC",
            )
            .map_err(|e| format!("prepare list_quarantined_attachments: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(QuarantineEntry {
                    attachment_id: row.get(0)?,
                    message_id: row.get(1)?,
                    account_id: row.get(2)?,
                    message_subject: row.get(3)?,
                    sender_address: row.get(4)?,
                    filename: row.get(5)?,
                    mime_type: row.get(6)?,
                    size_bytes: row.get::<_, i64>(7)? as u64,
                    sha256_hex: row.get(8)?,
                    threat_name: row.get(9)?,
                    scan_engine: row.get(10)?,
                    scan_detail: row.get(11)?,
                    scanned_at_ms: row.get(12)?,
                    blob_uuid: row.get(13)?,
                })
            })
            .map_err(|e| format!("query list_quarantined_attachments: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_quarantined_attachments: {e}"))?);
        }
        Ok(out)
    }

    /// Returns `(AttachmentRecord, account_id)` for integrity-verified quarantine/normal export.
    pub fn get_attachment_with_account(
        &self,
        attachment_id: &str,
    ) -> Result<Option<(AttachmentRecord, String)>, String> {
        self.conn
            .query_row(
                "SELECT a.id, a.message_id, a.part_id, a.filename, a.mime_type, a.size_bytes,
                        a.has_bidi_override, a.scan_state, a.blob_uuid, a.sha256_hex, a.quarantined,
                        a.scan_engine, a.scan_signature_version, a.scan_threat_name, a.scan_detail,
                        a.scanned_at_ms, m.account_id
                 FROM attachments a
                 JOIN messages m ON m.id = a.message_id
                 WHERE a.id = ?1",
                params![attachment_id],
                |row| {
                    let st_raw: String = row.get(7)?;
                    Ok((
                        AttachmentRecord {
                            id: row.get(0)?,
                            message_id: row.get(1)?,
                            part_id: row.get(2)?,
                            filename: row.get(3)?,
                            mime_type: row.get(4)?,
                            size_bytes: row.get::<_, i64>(5)? as u64,
                            has_bidi_override: row.get::<_, i64>(6)? != 0,
                            scan_state: parse_scan_state(&st_raw),
                            blob_uuid: row.get(8)?,
                            sha256_hex: row.get(9)?,
                            quarantined: row.get::<_, i64>(10)? != 0,
                            scan_engine: row.get(11)?,
                            scan_signature_version: row.get(12)?,
                            scan_threat_name: row.get(13)?,
                            scan_detail: row.get(14)?,
                            scanned_at_ms: row.get(15)?,
                        },
                        row.get(16)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("get_attachment_with_account failed: {e}"))
    }

    /// Deletes a quarantined attachment record and returns its `blob_uuid` for ciphertext erasure.
    pub fn delete_quarantined_attachment(
        &self,
        attachment_id: &str,
    ) -> Result<Option<String>, String> {
        let found: Option<(String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT message_id, blob_uuid FROM attachments WHERE id = ?1 AND (quarantined = 1 OR scan_state = 'Infected')",
                params![attachment_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("lookup delete_quarantined_attachment: {e}"))?;
        let Some((msg_id, blob_uuid)) = found else {
            return Ok(None);
        };
        self.conn
            .execute(
                "DELETE FROM attachments WHERE id = ?1",
                params![attachment_id],
            )
            .map_err(|e| format!("delete quarantined attachment failed: {e}"))?;
        let has_more: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM attachments WHERE message_id = ?1",
                params![msg_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_more == 0 {
            let _ = self.conn.execute(
                "UPDATE messages SET has_attachments = 0, scan_state = NULL WHERE id = ?1",
                params![msg_id],
            );
        } else {
            self.refresh_message_scan_summary(&msg_id)?;
        }
        Ok(blob_uuid)
    }

    pub fn list_messages(
        &self,
        account_id: Option<&str>,
        folder_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MessageRecord>, String> {
        self.search_messages(account_id, folder_id, "", limit)
    }

    /// Resolves all folder IDs belonging to Unified Inbox (`kind = 'Inbox'` or `lower(id) = 'inbox'`).
    pub fn resolve_unified_inbox_folder_ids(&self) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id FROM folders
                 WHERE kind = 'Inbox' OR lower(id) = 'inbox'
                 ORDER BY id ASC",
            )
            .map_err(|e| format!("prepare resolve_unified_inbox_folder_ids: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query resolve_unified_inbox_folder_ids: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row resolve_unified_inbox_folder_ids: {e}"))?);
        }
        if out.is_empty() {
            out.push("inbox".to_owned());
        }
        Ok(out)
    }

    fn build_kway_inbox_subquery(
        inbox_ids: &[String],
        limit: usize,
        offset: usize,
    ) -> (String, Vec<rusqlite::types::Value>) {
        let branch_cap = offset.saturating_add(limit) as i64;
        let mut branches = Vec::with_capacity(inbox_ids.len());
        let mut values: Vec<rusqlite::types::Value> = Vec::with_capacity(inbox_ids.len() * 2 + 2);
        for fid in inbox_ids {
            branches.push(
                "SELECT _rid, _dt, _id FROM (
                     SELECT m.rowid AS _rid, m.date_epoch_ms AS _dt, m.id AS _id
                     FROM messages m
                     WHERE m.folder_id = ?
                     ORDER BY m.date_epoch_ms DESC, m.id DESC
                     LIMIT ?
                 )",
            );
            values.push(fid.clone().into());
            values.push(branch_cap.into());
        }
        values.push((limit as i64).into());
        values.push((offset as i64).into());
        let sql = format!(
            "SELECT _rid, _dt, _id FROM ({}) ORDER BY _dt DESC, _id DESC LIMIT ? OFFSET ?",
            branches.join(" UNION ALL ")
        );
        (sql, values)
    }

    /// Searches encrypted metadata + contentless FTS5 body/CJK bigram index.
    /// Supports `from:`, `to:`, `has:attachment`, `before:<epoch_ms>`, `after:<epoch_ms>`.
    pub fn search_messages(
        &self,
        account_id: Option<&str>,
        folder_id: Option<&str>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<MessageRecord>, String> {
        let capped_limit = limit.clamp(1, 500);
        let parsed = parse_search_query(query);
        let mut clauses = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        let mut unified_inbox_ids: Option<Vec<String>> = None;
        let mut has_extra_filter = false;

        if let Some(a) = account_id {
            clauses.push("m.account_id = ?".to_owned());
            values.push(a.to_owned().into());
            has_extra_filter = true;
        }
        if let Some(f) = folder_id {
            if account_id.is_none() && f.eq_ignore_ascii_case("inbox") {
                let inbox_ids = self.resolve_unified_inbox_folder_ids()?;
                if inbox_ids.len() == 1 {
                    clauses.push("m.folder_id = ?".to_owned());
                    values.push(inbox_ids[0].clone().into());
                } else {
                    let ph = std::iter::repeat_n("?", inbox_ids.len())
                        .collect::<Vec<_>>()
                        .join(",");
                    clauses.push(format!("m.folder_id IN ({ph})"));
                    for fid in &inbox_ids {
                        values.push(fid.clone().into());
                    }
                }
                unified_inbox_ids = Some(inbox_ids);
            } else {
                clauses.push("m.folder_id = ?".to_owned());
                values.push(f.to_owned().into());
            }
        }
        if let Some(from_q) = parsed.from {
            clauses.push("(m.sender_address LIKE ? OR m.sender_name LIKE ?)".to_owned());
            let pat = format!("%{from_q}%");
            values.push(pat.clone().into());
            values.push(pat.into());
            has_extra_filter = true;
        }
        if let Some(to_q) = parsed.to {
            clauses.push("m.recipients_json LIKE ?".to_owned());
            values.push(format!("%{to_q}%").into());
            has_extra_filter = true;
        }
        if parsed.has_attachment {
            clauses.push("m.has_attachments = 1".to_owned());
            has_extra_filter = true;
        }
        if let Some(before_ms) = parsed.before_ms {
            clauses.push("m.date_epoch_ms < ?".to_owned());
            values.push(before_ms.into());
            has_extra_filter = true;
        }
        if let Some(after_ms) = parsed.after_ms {
            clauses.push("m.date_epoch_ms > ?".to_owned());
            values.push(after_ms.into());
            has_extra_filter = true;
        }

        let join_fts = if let Some(fts_expr) = parsed.fts_match {
            clauses.push("messages_fts MATCH ?".to_owned());
            values.push(fts_expr.into());
            has_extra_filter = true;
            "JOIN messages_fts ON messages_fts.rowid = m.rowid"
        } else {
            ""
        };

        let use_kway = matches!(&unified_inbox_ids, Some(ids) if !has_extra_filter && ids.len() >= 2 && ids.len() <= 16);
        let (sql, final_values) = if use_kway {
            let inbox_ids = unified_inbox_ids.as_deref().unwrap_or(&[]);
            let (kway_sql, kway_vals) = Self::build_kway_inbox_subquery(inbox_ids, capped_limit, 0);
            (
                format!(
                    "SELECT {MESSAGE_SELECT_COLS}
                     FROM ({kway_sql}) p
                     JOIN messages m ON m.rowid = p._rid
                     ORDER BY p._dt DESC, p._id DESC"
                ),
                kway_vals,
            )
        } else {
            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", clauses.join(" AND "))
            };
            values.push((capped_limit as i64).into());
            (
                format!(
                    "SELECT {MESSAGE_SELECT_COLS}
                     FROM (
                         SELECT m.rowid AS _rid
                         FROM messages m
                         {join_fts}
                         {where_sql}
                         ORDER BY m.date_epoch_ms DESC, m.id DESC
                         LIMIT ?
                     ) p
                     JOIN messages m ON m.rowid = p._rid
                     ORDER BY m.date_epoch_ms DESC, m.id DESC"
                ),
                values,
            )
        };

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("prepare search_messages: {e}"))?;
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            final_values.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let rows = stmt
            .query_map(params_refs.as_slice(), map_message_row)
            .map_err(|e| format!("query search_messages: {e}"))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row search_messages: {e}"))?);
        }
        Ok(out)
    }

    pub fn record_ledger_entry(&self, entry: &OutboundLedgerEntry) -> Result<i64, String> {
        self.conn
            .execute(
                "INSERT INTO outbound_ledger (timestamp_ms, category, target_host, reason, bytes_sent, allowed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    entry.timestamp_ms,
                    egress_cat_str(entry.category),
                    entry.target_host,
                    entry.reason,
                    entry.bytes_sent as i64,
                    i64::from(entry.allowed),
                ],
            )
            .map_err(|e| format!("insert outbound_ledger failed: {e}"))?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Updates an in-flight ledger entry in place (e.g. long-running bulk sync folder session).
    pub fn update_ledger_entry(
        &self,
        id: i64,
        timestamp_ms: i64,
        reason: &str,
        bytes_sent: u64,
        allowed: bool,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE outbound_ledger
                 SET timestamp_ms = ?1, reason = ?2, bytes_sent = ?3, allowed = ?4
                 WHERE id = ?5",
                params![timestamp_ms, reason, bytes_sent as i64, i64::from(allowed), id],
            )
            .map_err(|e| format!("update outbound_ledger failed: {e}"))?;
        Ok(())
    }

    /// Returns the exact total number of rows currently stored in `outbound_ledger`.
    pub fn count_ledger_entries(&self) -> Result<u64, String> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM outbound_ledger", [], |row| row.get(0))
            .map_err(|e| format!("count outbound_ledger failed: {e}"))?;
        Ok(n.max(0) as u64)
    }

    pub fn recent_ledger_entries(&self, limit: usize) -> Result<Vec<OutboundLedgerEntry>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp_ms, category, target_host, reason, bytes_sent, allowed
                 FROM outbound_ledger ORDER BY timestamp_ms DESC, id DESC LIMIT ?1",
            )
            .map_err(|e| format!("prepare recent_ledger_entries: {e}"))?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 200) as i64], |row| {
                let cat_raw: String = row.get(2)?;
                Ok(OutboundLedgerEntry {
                    id: row.get(0)?,
                    timestamp_ms: row.get(1)?,
                    category: parse_egress_cat(&cat_raw),
                    target_host: row.get(3)?,
                    reason: row.get(4)?,
                    bytes_sent: row.get::<_, i64>(5)? as u64,
                    allowed: row.get::<_, i64>(6)? != 0,
                })
            })
            .map_err(|e| format!("query recent_ledger_entries: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row recent_ledger_entries: {e}"))?);
        }
        Ok(out)
    }

    pub fn enqueue_pending_action(&self, action: &PendingAction) -> Result<bool, String> {
        let inserted = self
            .conn
            .execute(
                "INSERT INTO pending_actions (id, account_id, message_id, kind, payload_json, idempotency_key, attempts, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(idempotency_key) DO NOTHING",
                params![
                    action.id,
                    action.account_id,
                    action.message_id,
                    pending_kind_str(action.kind),
                    action.payload_json,
                    action.idempotency_key,
                    i64::from(action.attempts),
                    action.created_at_ms,
                ],
            )
            .map_err(|e| format!("enqueue pending_action failed: {e}"))?;
        Ok(inserted > 0)
    }

    pub fn list_pending_actions(&self) -> Result<Vec<PendingAction>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, message_id, kind, payload_json, idempotency_key, attempts, created_at_ms
                 FROM pending_actions ORDER BY created_at_ms ASC",
            )
            .map_err(|e| format!("prepare list_pending_actions: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let k_raw: String = row.get(3)?;
                Ok(PendingAction {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    message_id: row.get(2)?,
                    kind: parse_pending_kind(&k_raw),
                    payload_json: row.get(4)?,
                    idempotency_key: row.get(5)?,
                    attempts: row.get::<_, i64>(6)? as u32,
                    created_at_ms: row.get(7)?,
                })
            })
            .map_err(|e| format!("query list_pending_actions: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_pending_actions: {e}"))?);
        }
        Ok(out)
    }

    /// Selects a small idle-time batch (`<= 16` messages) needing reparse upgrade.
    pub fn next_reparse_batch(
        &self,
        target_version: u32,
        max_count: usize,
    ) -> Result<Vec<(String, Option<String>)>, String> {
        let cap = max_count.clamp(1, 16) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, raw_blob_uuid FROM messages
                 WHERE reparse_version < ?1
                 ORDER BY date_epoch_ms DESC
                 LIMIT ?2",
            )
            .map_err(|e| format!("prepare next_reparse_batch: {e}"))?;
        let rows = stmt
            .query_map(params![i64::from(target_version), cap], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|e| format!("query next_reparse_batch: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row next_reparse_batch: {e}"))?);
        }
        Ok(out)
    }

    pub fn mark_reparsed(&self, message_id: &str, version: u32, now_ms: i64) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE messages SET reparse_version = ?2 WHERE id = ?1",
                params![message_id, i64::from(version)],
            )
            .map_err(|e| format!("mark_reparsed message failed: {e}"))?;
        self.conn
            .execute(
                "UPDATE reparse_cursor SET target_version = ?1, updated_at_ms = ?2 WHERE id = 1",
                params![i64::from(version), now_ms],
            )
            .map_err(|e| format!("update reparse_cursor failed: {e}"))?;
        Ok(())
    }

    pub fn update_account_sync_state(
        &self,
        account_id: &str,
        state: AccountSyncState,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE accounts SET sync_state = ?2 WHERE id = ?1",
                params![account_id, sync_state_str(state)],
            )
            .map_err(|e| format!("update account sync_state failed: {e}"))?;
        Ok(())
    }

    pub fn upsert_account_endpoint(&self, ep: &AccountEndpointRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO account_endpoints (
                    account_id, imap_host, imap_port, imap_tls,
                    smtp_host, smtp_port, smtp_tls, auth_mode,
                    oauth_client_id, oauth_testing_mode, sent_folder_override
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(account_id) DO UPDATE SET
                    imap_host=excluded.imap_host, imap_port=excluded.imap_port, imap_tls=excluded.imap_tls,
                    smtp_host=excluded.smtp_host, smtp_port=excluded.smtp_port, smtp_tls=excluded.smtp_tls,
                    auth_mode=excluded.auth_mode, oauth_client_id=excluded.oauth_client_id,
                    oauth_testing_mode=excluded.oauth_testing_mode,
                    sent_folder_override=excluded.sent_folder_override",
                params![
                    ep.account_id,
                    ep.imap_host,
                    i64::from(ep.imap_port),
                    tls_mode_str(ep.imap_tls),
                    ep.smtp_host,
                    i64::from(ep.smtp_port),
                    tls_mode_str(ep.smtp_tls),
                    auth_mode_str(ep.auth_mode),
                    ep.oauth_client_id,
                    i64::from(ep.oauth_testing_mode),
                    ep.sent_folder_override,
                ],
            )
            .map_err(|e| format!("upsert account_endpoint failed: {e}"))?;
        Ok(())
    }

    pub fn get_account_endpoint(
        &self,
        account_id: &str,
    ) -> Result<Option<AccountEndpointRecord>, String> {
        self.conn
            .query_row(
                "SELECT account_id, imap_host, imap_port, imap_tls,
                        smtp_host, smtp_port, smtp_tls, auth_mode,
                        oauth_client_id, oauth_testing_mode, sent_folder_override
                 FROM account_endpoints WHERE account_id = ?1",
                params![account_id],
                |row| {
                    let imap_tls_raw: String = row.get(3)?;
                    let smtp_tls_raw: String = row.get(6)?;
                    let auth_raw: String = row.get(7)?;
                    Ok(AccountEndpointRecord {
                        account_id: row.get(0)?,
                        imap_host: row.get(1)?,
                        imap_port: row.get::<_, i64>(2)? as u16,
                        imap_tls: parse_tls_mode(&imap_tls_raw),
                        smtp_host: row.get(4)?,
                        smtp_port: row.get::<_, i64>(5)? as u16,
                        smtp_tls: parse_tls_mode(&smtp_tls_raw),
                        auth_mode: parse_auth_mode(&auth_raw),
                        oauth_client_id: row.get(8)?,
                        oauth_testing_mode: row.get::<_, i64>(9)? != 0,
                        sent_folder_override: row.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("query account_endpoint failed: {e}"))
    }

    pub fn list_configured_endpoint_account_ids(&self) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT account_id FROM account_endpoints ORDER BY account_id ASC")
            .map_err(|e| format!("prepare list_configured_endpoint_account_ids: {e}"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| format!("query list_configured_endpoint_account_ids: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_configured_endpoint_account_ids: {e}"))?);
        }
        Ok(out)
    }

    pub fn store_account_secret(
        &self,
        oauth_key: &SecretKey,
        account_id: &str,
        secret: &StoredAccountSecret,
        now_ms: i64,
    ) -> Result<(), String> {
        let sealed = seal_account_secret(oauth_key, account_id, secret)?;
        self.conn
            .execute(
                "INSERT INTO account_secrets (account_id, nonce, ciphertext, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id) DO UPDATE SET
                    nonce=excluded.nonce, ciphertext=excluded.ciphertext, updated_at_ms=excluded.updated_at_ms",
                params![account_id, sealed.nonce, sealed.ciphertext, now_ms],
            )
            .map_err(|e| format!("store account_secret failed: {e}"))?;
        Ok(())
    }

    pub fn load_account_secret(
        &self,
        oauth_key: &SecretKey,
        account_id: &str,
    ) -> Result<Option<StoredAccountSecret>, String> {
        let sealed: Option<SealedSecretRecord> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM account_secrets WHERE account_id = ?1",
                params![account_id],
                |row| {
                    Ok(SealedSecretRecord {
                        nonce: row.get(0)?,
                        ciphertext: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("query account_secret failed: {e}"))?;
        match sealed {
            Some(env) => open_account_secret(oauth_key, account_id, &env).map(Some),
            None => Ok(None),
        }
    }

    pub fn store_app_secret(
        &self,
        oauth_key: &SecretKey,
        key: &str,
        plaintext: &[u8],
        now_ms: i64,
    ) -> Result<(), String> {
        let aad = format!("tmail:app_secret:v1:{key}");
        let sealed = seal_raw_secret(oauth_key, aad.as_bytes(), plaintext)?;
        self.conn
            .execute(
                "INSERT INTO app_secrets (key, nonce, ciphertext, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(key) DO UPDATE SET
                    nonce=excluded.nonce, ciphertext=excluded.ciphertext, updated_at_ms=excluded.updated_at_ms",
                params![key, sealed.nonce, sealed.ciphertext, now_ms],
            )
            .map_err(|e| format!("store app_secret failed: {e}"))?;
        Ok(())
    }

    pub fn load_app_secret(
        &self,
        oauth_key: &SecretKey,
        key: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let sealed: Option<SealedSecretRecord> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM app_secrets WHERE key = ?1",
                params![key],
                |row| {
                    Ok(SealedSecretRecord {
                        nonce: row.get(0)?,
                        ciphertext: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("query app_secret failed: {e}"))?;
        match sealed {
            Some(env) => {
                let aad = format!("tmail:app_secret:v1:{key}");
                open_raw_secret(oauth_key, aad.as_bytes(), &env)
                    .map(|z| Some(z.to_vec()))
            }
            None => Ok(None),
        }
    }

    pub fn delete_app_secret(&self, key: &str) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM app_secrets WHERE key = ?1", params![key])
            .map_err(|e| format!("delete app_secret failed: {e}"))?;
        Ok(())
    }

    pub fn get_folder(&self, folder_id: &str) -> Result<Option<FolderRecord>, String> {
        self.conn
            .query_row(
                "SELECT id, account_id, remote_name, label, kind, uid_validity, uid_next, highest_modseq, unread_count, total_count
                 FROM folders WHERE id = ?1",
                params![folder_id],
                |row| {
                    let kind_raw: String = row.get(4)?;
                    Ok(FolderRecord {
                        id: row.get(0)?,
                        account_id: row.get(1)?,
                        remote_name: row.get(2)?,
                        label: row.get(3)?,
                        kind: parse_folder_kind(&kind_raw),
                        uid_validity: row.get::<_, i64>(5)? as u32,
                        uid_next: row.get::<_, i64>(6)? as u32,
                        highest_modseq: row.get::<_, i64>(7)? as u64,
                        unread_count: row.get::<_, i64>(8)? as u32,
                        total_count: row.get::<_, i64>(9)? as u32,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("get_folder failed: {e}"))
    }

    /// Safely handles IMAP UIDVALIDITY changes by clearing local UIDs inside one transaction
    /// while preserving local drafts, `pending_actions`, and `outbound_queue`.
    pub fn invalidate_folder_uids(
        &self,
        folder_id: &str,
        new_uid_validity: u32,
    ) -> Result<usize, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin invalidate_folder_uids tx failed: {e}"))?;
        let cleared = tx
            .execute(
                "UPDATE messages SET uid = NULL WHERE folder_id = ?1 AND uid IS NOT NULL",
                params![folder_id],
            )
            .map_err(|e| format!("clear folder message uids failed: {e}"))?;
        tx.execute(
            "UPDATE folders SET uid_validity = ?2, uid_next = 1, highest_modseq = 0 WHERE id = ?1",
            params![folder_id, i64::from(new_uid_validity)],
        )
        .map_err(|e| format!("update folder uid_validity failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit invalidate_folder_uids failed: {e}"))?;
        Ok(cleared)
    }

    pub fn get_message_by_id(&self, message_id: &str) -> Result<Option<MessageRecord>, String> {
        let sql = format!(
            "SELECT {MESSAGE_SELECT_COLS}
             FROM messages m
             WHERE m.id = ?1
             LIMIT 1"
        );
        self.conn
            .query_row(&sql, params![message_id], map_message_row)
            .optional()
            .map_err(|e| format!("get_message_by_id failed: {e}"))
    }

    pub fn min_folder_uid(&self, folder_id: &str) -> Result<Option<u32>, String> {
        let val: Option<i64> = self
            .conn
            .query_row(
                "SELECT MIN(uid) FROM messages WHERE folder_id = ?1 AND uid IS NOT NULL",
                params![folder_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("min_folder_uid failed: {e}"))?;
        Ok(val.and_then(|v| u32::try_from(v).ok()))
    }

    pub fn find_message_by_gm_msgid(
        &self,
        account_id: &str,
        gm_msgid: u64,
    ) -> Result<Option<MessageRecord>, String> {
        let sql = format!(
            "SELECT {MESSAGE_SELECT_COLS}
             FROM messages m
             WHERE m.account_id = ?1 AND m.gm_msgid = ?2
             LIMIT 1"
        );
        self.conn
            .query_row(&sql, params![account_id, gm_msgid as i64], map_message_row)
            .optional()
            .map_err(|e| format!("find_message_by_gm_msgid failed: {e}"))
    }

    pub fn find_message_by_folder_uid(
        &self,
        folder_id: &str,
        uid: u32,
    ) -> Result<Option<MessageRecord>, String> {
        let sql = format!(
            "SELECT {MESSAGE_SELECT_COLS}
             FROM messages m
             WHERE m.folder_id = ?1 AND m.uid = ?2
             LIMIT 1"
        );
        self.conn
            .query_row(&sql, params![folder_id, i64::from(uid)], map_message_row)
            .optional()
            .map_err(|e| format!("find_message_by_folder_uid failed: {e}"))
    }

    pub fn resolve_thread_id(
        &self,
        account_id: &str,
        gm_thrid: Option<u64>,
        message_id: Option<&str>,
        in_reply_to: Option<&str>,
        references_header: Option<&str>,
        fallback_id: &str,
    ) -> Result<String, String> {
        if let Some(thrid) = gm_thrid {
            let existing: Option<String> = self
                .conn
                .query_row(
                    "SELECT thread_id FROM messages WHERE account_id = ?1 AND gm_thrid = ?2 LIMIT 1",
                    params![account_id, thrid as i64],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("lookup gm_thrid failed: {e}"))?;
            return Ok(existing.unwrap_or_else(|| format!("gm-thr-{thrid}")));
        }

        let mut candidates: Vec<&str> = Vec::new();
        if let Some(irt) = in_reply_to.map(str::trim).filter(|s| !s.is_empty()) {
            candidates.push(irt);
        }
        if let Some(refs) = references_header {
            for token in refs.split_whitespace() {
                if !token.is_empty() && !candidates.contains(&token) {
                    candidates.push(token);
                }
            }
        }
        for candidate in candidates {
            let found: Option<String> = self
                .conn
                .query_row(
                    "SELECT thread_id FROM messages WHERE account_id = ?1 AND message_id = ?2 LIMIT 1",
                    params![account_id, candidate],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("lookup thread parent failed: {e}"))?;
            if let Some(tid) = found {
                return Ok(tid);
            }
        }
        if let Some(mid) = message_id.map(str::trim).filter(|s| !s.is_empty()) {
            let found: Option<String> = self
                .conn
                .query_row(
                    "SELECT thread_id FROM messages WHERE account_id = ?1 AND in_reply_to = ?2 LIMIT 1",
                    params![account_id, mid],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("lookup thread child failed: {e}"))?;
            if let Some(tid) = found {
                return Ok(tid);
            }
            return Ok(format!("thr-{mid}"));
        }
        Ok(format!("thr-{fallback_id}"))
    }

    pub fn update_message_raw_blob(
        &self,
        message_id: &str,
        raw_blob_uuid: &str,
        preview: Option<&str>,
    ) -> Result<(), String> {
        if let Some(prev) = preview {
            self.conn
                .execute(
                    "UPDATE messages SET raw_blob_uuid = ?2, preview = ?3 WHERE id = ?1",
                    params![message_id, raw_blob_uuid, prev],
                )
                .map_err(|e| format!("update raw_blob_uuid and preview failed: {e}"))?;
        } else {
            self.conn
                .execute(
                    "UPDATE messages SET raw_blob_uuid = ?2 WHERE id = ?1",
                    params![message_id, raw_blob_uuid],
                )
                .map_err(|e| format!("update raw_blob_uuid failed: {e}"))?;
        }
        Ok(())
    }

    pub fn apply_local_flag_mutation(
        &self,
        message_id: &str,
        unread: Option<bool>,
        starred: Option<bool>,
        move_folder_id: Option<&str>,
    ) -> Result<(), String> {
        if let Some(u) = unread {
            self.conn
                .execute(
                    "UPDATE messages SET unread = ?2 WHERE id = ?1",
                    params![message_id, i64::from(u)],
                )
                .map_err(|e| format!("update unread failed: {e}"))?;
        }
        if let Some(s) = starred {
            self.conn
                .execute(
                    "UPDATE messages SET starred = ?2 WHERE id = ?1",
                    params![message_id, i64::from(s)],
                )
                .map_err(|e| format!("update starred failed: {e}"))?;
        }
        if let Some(fid) = move_folder_id {
            self.conn
                .execute(
                    "UPDATE messages SET folder_id = ?2, uid = NULL WHERE id = ?1",
                    params![message_id, fid],
                )
                .map_err(|e| format!("move message folder failed: {e}"))?;
        }
        Ok(())
    }

    pub fn recompute_folder_counts(&self, folder_id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE folders
                 SET unread_count = COALESCE((SELECT SUM(CASE WHEN unread != 0 THEN 1 ELSE 0 END) FROM messages WHERE folder_id = ?1), 0),
                     total_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1)
                 WHERE id = ?1",
                params![folder_id],
            )
            .map_err(|e| format!("recompute folder counts failed: {e}"))?;
        Ok(())
    }

    pub fn complete_pending_action(&self, action_id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "DELETE FROM pending_actions WHERE id = ?1",
                params![action_id],
            )
            .map_err(|e| format!("complete pending_action failed: {e}"))?;
        Ok(())
    }

    pub fn record_pending_action_attempt(&self, action_id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE pending_actions SET attempts = attempts + 1 WHERE id = ?1",
                params![action_id],
            )
            .map_err(|e| format!("increment pending_action attempts failed: {e}"))?;
        Ok(())
    }

    pub fn upsert_sync_failure(&self, failure: &SyncFailureRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO sync_failures (id, account_id, folder_id, uid, error_kind, attempts, next_retry_at_ms, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                    attempts=excluded.attempts,
                    next_retry_at_ms=excluded.next_retry_at_ms,
                    last_error=excluded.last_error",
                params![
                    failure.id,
                    failure.account_id,
                    failure.folder_id,
                    failure.uid.map(i64::from),
                    failure.error_kind,
                    i64::from(failure.attempts),
                    failure.next_retry_at_ms,
                    failure.last_error,
                ],
            )
            .map_err(|e| format!("upsert sync_failure failed: {e}"))?;
        Ok(())
    }

    pub fn list_due_sync_failures(
        &self,
        account_id: &str,
        now_ms: i64,
    ) -> Result<Vec<SyncFailureRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, folder_id, uid, error_kind, attempts, next_retry_at_ms, last_error
                 FROM sync_failures
                 WHERE account_id = ?1 AND next_retry_at_ms <= ?2
                 ORDER BY next_retry_at_ms ASC",
            )
            .map_err(|e| format!("prepare list_due_sync_failures: {e}"))?;
        let rows = stmt
            .query_map(params![account_id, now_ms], map_sync_failure_row)
            .map_err(|e| format!("query list_due_sync_failures: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_due_sync_failures: {e}"))?);
        }
        Ok(out)
    }

    pub fn clear_sync_failure(&self, failure_id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "DELETE FROM sync_failures WHERE id = ?1",
                params![failure_id],
            )
            .map_err(|e| format!("clear_sync_failure failed: {e}"))?;
        Ok(())
    }

    /// Returns `true` when `failure_id` has reached `max_attempts` or is still within retry backoff.
    pub fn is_sync_failure_backed_off(
        &self,
        failure_id: &str,
        now_ms: i64,
        max_attempts: u32,
    ) -> Result<bool, String> {
        let row: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT attempts, next_retry_at_ms FROM sync_failures WHERE id = ?1 LIMIT 1",
                params![failure_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("query is_sync_failure_backed_off failed: {e}"))?;
        Ok(row.is_some_and(|(attempts, next_retry)| {
            attempts >= i64::from(max_attempts) || now_ms < next_retry
        }))
    }

    pub fn enqueue_outbound(&self, item: &OutboundQueueRecord) -> Result<bool, String> {
        let inserted = self
            .conn
            .execute(
                "INSERT INTO outbound_queue (
                    id, account_id, idempotency_key, from_address, recipients_json,
                    subject, raw_blob_uuid, smtp_message_id, status, send_after_ms,
                    attempts, last_error, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(idempotency_key) DO NOTHING",
                params![
                    item.id,
                    item.account_id,
                    item.idempotency_key,
                    item.from_address,
                    item.recipients_json,
                    item.subject,
                    item.raw_blob_uuid,
                    item.smtp_message_id,
                    outbound_status_str(item.status),
                    item.send_after_ms,
                    i64::from(item.attempts),
                    item.last_error,
                    item.created_at_ms,
                ],
            )
            .map_err(|e| format!("enqueue outbound failed: {e}"))?;
        Ok(inserted > 0)
    }

    /// Cancels an outbound item only if it is still within its undo delay window.
    pub fn cancel_outbound_if_delayed(&self, outbound_id: &str) -> Result<bool, String> {
        let updated = self
            .conn
            .execute(
                "UPDATE outbound_queue SET status = 'Cancelled'
                 WHERE id = ?1 AND status = 'DelayedUndo'",
                params![outbound_id],
            )
            .map_err(|e| format!("cancel outbound failed: {e}"))?;
        Ok(updated > 0)
    }

    /// Claims items due for SMTP dispatch or IMAP Sent APPEND recovery without resending SMTP.
    pub fn claim_due_outbound(&self, now_ms: i64) -> Result<Vec<OutboundQueueRecord>, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin claim_due_outbound tx failed: {e}"))?;

        let mut items = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, account_id, idempotency_key, from_address, recipients_json,
                            subject, raw_blob_uuid, smtp_message_id, status, send_after_ms,
                            attempts, last_error, created_at_ms
                     FROM outbound_queue
                     WHERE (status = 'DelayedUndo' AND send_after_ms <= ?1)
                        OR status = 'Ready'
                        OR status = 'SentNeedsAppend'
                     ORDER BY created_at_ms ASC",
                )
                .map_err(|e| format!("prepare claim_due_outbound: {e}"))?;
            let rows = stmt
                .query_map(params![now_ms], map_outbound_row)
                .map_err(|e| format!("query claim_due_outbound: {e}"))?;
            for r in rows {
                items.push(r.map_err(|e| format!("row claim_due_outbound: {e}"))?);
            }
        }

        for item in &items {
            if matches!(
                item.status,
                OutboundSendStatus::DelayedUndo | OutboundSendStatus::Ready
            ) {
                tx.execute(
                    "UPDATE outbound_queue SET status = 'Sending' WHERE id = ?1",
                    params![item.id],
                )
                .map_err(|e| format!("mark outbound Sending failed: {e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("commit claim_due_outbound failed: {e}"))?;
        Ok(items)
    }

    pub fn transition_outbound_status(
        &self,
        outbound_id: &str,
        status: OutboundSendStatus,
        attempts: u32,
        last_error: Option<&str>,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE outbound_queue
                 SET status = ?2, attempts = ?3, last_error = ?4
                 WHERE id = ?1",
                params![
                    outbound_id,
                    outbound_status_str(status),
                    i64::from(attempts),
                    last_error
                ],
            )
            .map_err(|e| format!("transition outbound status failed: {e}"))?;
        Ok(())
    }

    pub fn list_outbound_queue(
        &self,
        account_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<OutboundQueueRecord>, String> {
        let cap = limit.clamp(1, 200) as i64;
        let (sql, has_acct) = match account_id {
            Some(_) => (
                "SELECT id, account_id, idempotency_key, from_address, recipients_json,
                        subject, raw_blob_uuid, smtp_message_id, status, send_after_ms,
                        attempts, last_error, created_at_ms
                 FROM outbound_queue WHERE account_id = ?1 ORDER BY created_at_ms DESC LIMIT ?2",
                true,
            ),
            None => (
                "SELECT id, account_id, idempotency_key, from_address, recipients_json,
                        subject, raw_blob_uuid, smtp_message_id, status, send_after_ms,
                        attempts, last_error, created_at_ms
                 FROM outbound_queue ORDER BY created_at_ms DESC LIMIT ?1",
                false,
            ),
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("prepare list_outbound_queue: {e}"))?;
        let rows = if has_acct {
            stmt.query_map(params![account_id.unwrap_or_default(), cap], map_outbound_row)
        } else {
            stmt.query_map(params![cap], map_outbound_row)
        }
        .map_err(|e| format!("query list_outbound_queue: {e}"))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_outbound_queue: {e}"))?);
        }
        Ok(out)
    }

    pub fn enqueue_notification(&self, rec: &NotificationOutboxRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO notification_outbox (id, account_id, message_id, dispatched, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO NOTHING",
                params![
                    rec.id,
                    rec.account_id,
                    rec.message_id,
                    i64::from(rec.dispatched),
                    rec.created_at_ms,
                ],
            )
            .map_err(|e| format!("enqueue notification failed: {e}"))?;
        Ok(())
    }

    pub fn list_pending_notifications(&self) -> Result<Vec<NotificationOutboxRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, message_id, dispatched, created_at_ms
                 FROM notification_outbox WHERE dispatched = 0 ORDER BY created_at_ms ASC",
            )
            .map_err(|e| format!("prepare list_pending_notifications: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(NotificationOutboxRecord {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    message_id: row.get(2)?,
                    dispatched: row.get::<_, i64>(3)? != 0,
                    created_at_ms: row.get(4)?,
                })
            })
            .map_err(|e| format!("query list_pending_notifications: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_pending_notifications: {e}"))?);
        }
        Ok(out)
    }

    pub fn mark_notification_dispatched(&self, id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE notification_outbox SET dispatched = 1 WHERE id = ?1",
                params![id],
            )
            .map_err(|e| format!("mark_notification_dispatched failed: {e}"))?;
        Ok(())
    }

    /// Releases unused SQLite page cache memory at explicit idle boundaries.
    pub fn shrink_memory(&self) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA shrink_memory;")
            .map_err(|e| format!("PRAGMA shrink_memory failed: {e}"))
    }

    /// Opens a pre-unlocked read-only SQLCipher 4 connection for lock-free WAL concurrent
    /// virtual-list pagination and search while background bulk sync writes run.
    pub fn open_encrypted_readonly(path: &Path, db_key: &SecretKey) -> Result<Self, String> {
        let conn = Connection::open(path)
            .map_err(|e| format!("open readonly db {} failed: {e}", path.display()))?;
        let hex_key = db_key.to_hex_zeroizing();
        let pragma_key =
            zeroize::Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex_key.as_str()));
        conn.execute_batch(&pragma_key)
            .map_err(|e| format!("apply SQLCipher readonly key failed: {e}"))?;
        drop(pragma_key);
        drop(hex_key);
        conn.execute_batch(
            "PRAGMA cipher_compatibility = 4;
             PRAGMA temp_store = MEMORY;
             PRAGMA busy_timeout = 5000;
             PRAGMA query_only = ON;",
        )
        .map_err(|e| format!("configure readonly SQLCipher pragmas failed: {e}"))?;
        let cipher_ver: Option<String> = conn
            .query_row("PRAGMA cipher_version;", [], |row| row.get(0))
            .optional()
            .map_err(|e| format!("query readonly cipher_version failed: {e}"))?;
        if cipher_ver.as_deref().unwrap_or("").is_empty() {
            return Err("SQLCipher cipher_version is empty on readonly conn".to_owned());
        }
        Ok(Self { conn })
    }

    /// Non-blocking passive WAL checkpoint used periodically during bulk sync.
    pub fn checkpoint_wal_passive(&self) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(|e| format!("PRAGMA wal_checkpoint(PASSIVE) failed: {e}"))
    }

    pub fn get_folder_sync_state(
        &self,
        folder_id: &str,
    ) -> Result<Option<FolderSyncStateRecord>, String> {
        self.conn
            .query_row(
                "SELECT folder_id, account_id, uid_validity, remote_exists, synced_headers,
                        synced_bodies, lowest_synced_uid, last_seq_hint, headers_complete,
                        bodies_complete, status, last_error, updated_at_ms
                 FROM folder_sync_state WHERE folder_id = ?1",
                params![folder_id],
                |r| {
                    Ok(FolderSyncStateRecord {
                        folder_id: r.get(0)?,
                        account_id: r.get(1)?,
                        uid_validity: r.get::<_, i64>(2)?.max(0) as u32,
                        remote_exists: r.get::<_, i64>(3)?.max(0) as u32,
                        synced_headers: r.get::<_, i64>(4)?.max(0) as u32,
                        synced_bodies: r.get::<_, i64>(5)?.max(0) as u32,
                        lowest_synced_uid: r
                            .get::<_, Option<i64>>(6)?
                            .and_then(|v| u32::try_from(v).ok()),
                        last_seq_hint: r
                            .get::<_, Option<i64>>(7)?
                            .and_then(|v| u32::try_from(v).ok()),
                        headers_complete: r.get::<_, i64>(8)? != 0,
                        bodies_complete: r.get::<_, i64>(9)? != 0,
                        status: BulkSyncRunStatus::from_db_str(&r.get::<_, String>(10)?),
                        last_error: r.get(11)?,
                        updated_at_ms: r.get(12)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("get_folder_sync_state failed: {e}"))
    }

    pub fn list_folder_sync_states(
        &self,
        account_id: Option<&str>,
    ) -> Result<Vec<FolderSyncStateRecord>, String> {
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok(FolderSyncStateRecord {
                folder_id: r.get(0)?,
                account_id: r.get(1)?,
                uid_validity: r.get::<_, i64>(2)?.max(0) as u32,
                remote_exists: r.get::<_, i64>(3)?.max(0) as u32,
                synced_headers: r.get::<_, i64>(4)?.max(0) as u32,
                synced_bodies: r.get::<_, i64>(5)?.max(0) as u32,
                lowest_synced_uid: r
                    .get::<_, Option<i64>>(6)?
                    .and_then(|v| u32::try_from(v).ok()),
                last_seq_hint: r
                    .get::<_, Option<i64>>(7)?
                    .and_then(|v| u32::try_from(v).ok()),
                headers_complete: r.get::<_, i64>(8)? != 0,
                bodies_complete: r.get::<_, i64>(9)? != 0,
                status: BulkSyncRunStatus::from_db_str(&r.get::<_, String>(10)?),
                last_error: r.get(11)?,
                updated_at_ms: r.get(12)?,
            })
        };
        let mut out = Vec::new();
        if let Some(aid) = account_id {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT folder_id, account_id, uid_validity, remote_exists, synced_headers,
                            synced_bodies, lowest_synced_uid, last_seq_hint, headers_complete,
                            bodies_complete, status, last_error, updated_at_ms
                     FROM folder_sync_state WHERE account_id = ?1 ORDER BY folder_id ASC",
                )
                .map_err(|e| format!("prepare list_folder_sync_states: {e}"))?;
            let rows = stmt
                .query_map(params![aid], map_row)
                .map_err(|e| format!("query list_folder_sync_states: {e}"))?;
            for item in rows {
                out.push(item.map_err(|e| format!("row list_folder_sync_states: {e}"))?);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT folder_id, account_id, uid_validity, remote_exists, synced_headers,
                            synced_bodies, lowest_synced_uid, last_seq_hint, headers_complete,
                            bodies_complete, status, last_error, updated_at_ms
                     FROM folder_sync_state ORDER BY account_id ASC, folder_id ASC",
                )
                .map_err(|e| format!("prepare list_folder_sync_states all: {e}"))?;
            let rows = stmt
                .query_map([], map_row)
                .map_err(|e| format!("query list_folder_sync_states all: {e}"))?;
            for item in rows {
                out.push(item.map_err(|e| format!("row list_folder_sync_states all: {e}"))?);
            }
        }
        Ok(out)
    }

    pub fn upsert_folder_sync_state(&self, st: &FolderSyncStateRecord) -> Result<(), String> {
        Self::upsert_folder_sync_state_on_conn(&self.conn, st)
    }

    fn upsert_folder_sync_state_on_conn(
        conn: &Connection,
        st: &FolderSyncStateRecord,
    ) -> Result<(), String> {
        conn.execute(
            "INSERT INTO folder_sync_state (
                folder_id, account_id, uid_validity, remote_exists, synced_headers,
                synced_bodies, lowest_synced_uid, last_seq_hint, headers_complete,
                bodies_complete, status, last_error, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(folder_id) DO UPDATE SET
                uid_validity=excluded.uid_validity,
                remote_exists=excluded.remote_exists,
                synced_headers=excluded.synced_headers,
                synced_bodies=excluded.synced_bodies,
                lowest_synced_uid=excluded.lowest_synced_uid,
                last_seq_hint=excluded.last_seq_hint,
                headers_complete=excluded.headers_complete,
                bodies_complete=excluded.bodies_complete,
                status=excluded.status,
                last_error=excluded.last_error,
                updated_at_ms=excluded.updated_at_ms",
            params![
                st.folder_id,
                st.account_id,
                i64::from(st.uid_validity),
                i64::from(st.remote_exists),
                i64::from(st.synced_headers),
                i64::from(st.synced_bodies),
                st.lowest_synced_uid.map(i64::from),
                st.last_seq_hint.map(i64::from),
                i64::from(st.headers_complete),
                i64::from(st.bodies_complete),
                st.status.as_str(),
                st.last_error,
                st.updated_at_ms,
            ],
        )
        .map_err(|e| format!("upsert_folder_sync_state failed: {e}"))?;
        Ok(())
    }

    pub fn count_folder_messages_and_bodies(&self, folder_id: &str) -> Result<(u32, u32), String> {
        self.conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(CASE WHEN raw_blob_uuid IS NOT NULL THEN 1 ELSE 0 END), 0)
                 FROM messages WHERE folder_id = ?1",
                params![folder_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as u32,
                        r.get::<_, i64>(1)?.max(0) as u32,
                    ))
                },
            )
            .map_err(|e| format!("count_folder_messages_and_bodies failed: {e}"))
    }

    /// Reconciles remote `(uid, seen, flagged)` against already-cached messages in a single
    /// micro-transaction (skipping messages with un-replayed local `pending_actions` so user
    /// mutations are never clobbered), and returns the subset of UIDs missing locally.
    pub fn filter_missing_and_reconcile_flags(
        &self,
        folder_id: &str,
        uid_flags: &[(u32, bool, bool)],
    ) -> Result<FlagReconcileResult, String> {
        if uid_flags.is_empty() {
            return Ok(FlagReconcileResult::default());
        }
        let mut existing: HashMap<u32, (String, bool, bool)> = HashMap::new();
        for chunk in uid_flags.chunks(400) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT uid, id, unread, starred FROM messages
                 WHERE folder_id = ? AND uid IN ({placeholders})"
            );
            let mut vals: Vec<rusqlite::types::Value> = Vec::with_capacity(chunk.len() + 1);
            vals.push(folder_id.to_owned().into());
            for &(uid, _, _) in chunk {
                vals.push(i64::from(uid).into());
            }
            let refs: Vec<&dyn rusqlite::ToSql> =
                vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
            let mut stmt = self
                .conn
                .prepare(&sql)
                .map_err(|e| format!("prepare filter_missing_and_reconcile_flags: {e}"))?;
            let rows = stmt
                .query_map(refs.as_slice(), |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u32,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? != 0,
                        r.get::<_, i64>(3)? != 0,
                    ))
                })
                .map_err(|e| format!("query filter_missing_and_reconcile_flags: {e}"))?;
            for item in rows {
                let (uid, id, unread, starred) =
                    item.map_err(|e| format!("row filter_missing_and_reconcile_flags: {e}"))?;
                existing.insert(uid, (id, unread, starred));
            }
        }

        // Collect messages that have un-replayed local pending flag/move/delete actions.
        let mut protected_ids = std::collections::HashSet::new();
        if !existing.is_empty() {
            let ids: Vec<String> = existing.values().map(|v| v.0.clone()).collect();
            for chunk in ids.chunks(400) {
                let placeholders = std::iter::repeat_n("?", chunk.len())
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!(
                    "SELECT DISTINCT message_id FROM pending_actions WHERE message_id IN ({placeholders})"
                );
                let vals: Vec<rusqlite::types::Value> =
                    chunk.iter().map(|s| s.clone().into()).collect();
                let refs: Vec<&dyn rusqlite::ToSql> =
                    vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| format!("prepare protected pending_actions query: {e}"))?;
                let rows = stmt
                    .query_map(refs.as_slice(), |r| r.get::<_, String>(0))
                    .map_err(|e| format!("query protected pending_actions: {e}"))?;
                for item in rows {
                    protected_ids
                        .insert(item.map_err(|e| format!("row protected pending_actions: {e}"))?);
                }
            }
        }

        let mut missing_uids = Vec::new();
        let mut updates: Vec<(String, bool, bool)> = Vec::new();
        for &(uid, seen, flagged) in uid_flags {
            let Some((msg_id, cur_unread, cur_starred)) = existing.get(&uid) else {
                missing_uids.push(uid);
                continue;
            };
            if protected_ids.contains(msg_id) {
                continue;
            }
            let target_unread = !seen;
            if *cur_unread != target_unread || *cur_starred != flagged {
                updates.push((msg_id.clone(), target_unread, flagged));
            }
        }

        let flags_updated = updates.len();
        if !updates.is_empty() {
            let tx = self
                .conn
                .unchecked_transaction()
                .map_err(|e| format!("begin reconcile_flags tx failed: {e}"))?;
            for (msg_id, unread, starred) in &updates {
                tx.execute(
                    "UPDATE messages SET unread = ?2, starred = ?3 WHERE id = ?1",
                    params![msg_id, i64::from(*unread), i64::from(*starred)],
                )
                .map_err(|e| format!("update reconciled flags failed: {e}"))?;
            }
            tx.execute(
                "UPDATE folders
                 SET unread_count = COALESCE((SELECT SUM(CASE WHEN unread != 0 THEN 1 ELSE 0 END) FROM messages WHERE folder_id = ?1), 0),
                     total_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1)
                 WHERE id = ?1",
                params![folder_id],
            )
            .map_err(|e| format!("recompute folder counts after flag reconcile: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit reconcile_flags tx failed: {e}"))?;
        }
        Ok(FlagReconcileResult {
            missing_uids,
            flags_updated,
        })
    }

    /// Commits a micro-batch of synced message headers, FTS5 entries, attachment metadata,
    /// folder counts, and optional `folder_sync_state` checkpoint in ONE SQLCipher transaction.
    /// Historical backfill passes `emit_notifications = false` to avoid unread popup storms.
    pub fn ingest_synced_metadata_batch(
        &self,
        folder_id: &str,
        batch: &[SyncedMessageWrite],
        sync_state: Option<&FolderSyncStateRecord>,
        emit_notifications: bool,
        now_ms: i64,
    ) -> Result<usize, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin ingest_synced_metadata_batch tx: {e}"))?;
        let mut count = 0usize;
        for item in batch {
            Self::upsert_message_on_tx(&tx, &item.msg, &item.preview_body)?;
            for att in &item.attachments {
                tx.execute(
                    "INSERT INTO attachments (
                        id, message_id, part_id, filename, mime_type, size_bytes,
                        has_bidi_override, scan_state, blob_uuid, sha256_hex, quarantined
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(id) DO NOTHING",
                    params![
                        att.id,
                        att.message_id,
                        att.part_id,
                        att.filename,
                        att.mime_type,
                        att.size_bytes as i64,
                        i64::from(att.has_bidi_override),
                        scan_state_str(att.scan_state),
                        att.blob_uuid,
                        att.sha256_hex,
                        i64::from(att.quarantined),
                    ],
                )
                .map_err(|e| format!("batch insert attachment failed: {e}"))?;
            }
            if emit_notifications && item.msg.unread {
                let _ = tx.execute(
                    "INSERT OR IGNORE INTO notification_outbox (id, account_id, message_id, dispatched, created_at_ms)
                     VALUES (?1, ?2, ?3, 0, ?4)",
                    params![
                        format!("notif-{}", item.msg.id),
                        item.msg.account_id,
                        item.msg.id,
                        now_ms
                    ],
                );
            }
            count += 1;
        }
        if count > 0 {
            tx.execute(
                "UPDATE folders
                 SET unread_count = COALESCE((SELECT SUM(CASE WHEN unread != 0 THEN 1 ELSE 0 END) FROM messages WHERE folder_id = ?1), 0),
                     total_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1)
                 WHERE id = ?1",
                params![folder_id],
            )
            .map_err(|e| format!("batch recompute folder counts failed: {e}"))?;
        }
        if let Some(st) = sync_state {
            Self::upsert_folder_sync_state_on_conn(&tx, st)?;
        }
        tx.commit()
            .map_err(|e| format!("commit ingest_synced_metadata_batch tx: {e}"))?;
        Ok(count)
    }

    /// Selects a small batch of messages lacking a locally archived raw EML blob,
    /// supporting keyset pagination `before_cursor = Some((date_epoch_ms, uid))` so
    /// permanently unfetchable/expunged/oversized UIDs are skipped instead of looping forever.
    pub fn next_missing_body_batch(
        &self,
        account_id: &str,
        folder_id: &str,
        min_date_ms: Option<i64>,
        before_cursor: Option<(i64, u32)>,
        limit: usize,
    ) -> Result<Vec<(String, u32, i64)>, String> {
        let cap = limit.clamp(1, 50) as i64;
        let mut sql = String::from(
            "SELECT id, uid, date_epoch_ms FROM messages
             WHERE account_id = ?1 AND folder_id = ?2
               AND raw_blob_uuid IS NULL AND uid IS NOT NULL",
        );
        let mut values: Vec<rusqlite::types::Value> = vec![
            account_id.to_owned().into(),
            folder_id.to_owned().into(),
        ];
        if let Some(min_ms) = min_date_ms {
            sql.push_str(&format!(" AND date_epoch_ms >= ?{}", values.len() + 1));
            values.push(min_ms.into());
        }
        if let Some((cur_date, cur_uid)) = before_cursor {
            let p_date = values.len() + 1;
            let p_uid = values.len() + 2;
            sql.push_str(&format!(
                " AND (date_epoch_ms < ?{p_date} OR (date_epoch_ms = ?{p_date} AND uid < ?{p_uid}))"
            ));
            values.push(cur_date.into());
            values.push(i64::from(cur_uid).into());
        }
        let p_lim = values.len() + 1;
        sql.push_str(&format!(" ORDER BY date_epoch_ms DESC, uid DESC LIMIT ?{p_lim}"));
        values.push(cap.into());

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("prepare next_missing_body_batch: {e}"))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(values.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u32,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| format!("query next_missing_body_batch: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row next_missing_body_batch: {e}"))?);
        }
        Ok(out)
    }

    fn build_message_list_where(
        &self,
        spec: &MessageListQuerySpec,
    ) -> Result<(String, String, Vec<rusqlite::types::Value>, Option<Vec<String>>, bool), String> {
        let parsed = parse_search_query(&spec.search_query);
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        let mut unified_inbox_ids: Option<Vec<String>> = None;
        let mut has_extra_filter = false;

        if let Some(ref a) = spec.account_id {
            clauses.push("m.account_id = ?".to_owned());
            values.push(a.clone().into());
            has_extra_filter = true;
        }
        if let Some(ref f) = spec.folder_id {
            if spec.account_id.is_none() && f.eq_ignore_ascii_case("inbox") {
                let inbox_ids = self.resolve_unified_inbox_folder_ids()?;
                if inbox_ids.len() == 1 {
                    clauses.push("m.folder_id = ?".to_owned());
                    values.push(inbox_ids[0].clone().into());
                } else {
                    let ph = std::iter::repeat_n("?", inbox_ids.len())
                        .collect::<Vec<_>>()
                        .join(",");
                    clauses.push(format!("m.folder_id IN ({ph})"));
                    for fid in &inbox_ids {
                        values.push(fid.clone().into());
                    }
                }
                unified_inbox_ids = Some(inbox_ids);
            } else {
                clauses.push("m.folder_id = ?".to_owned());
                values.push(f.clone().into());
            }
        }
        if spec.filter_unread {
            clauses.push("m.unread != 0".to_owned());
            has_extra_filter = true;
        }
        if spec.filter_starred {
            clauses.push("m.starred != 0".to_owned());
            has_extra_filter = true;
        }
        if spec.filter_attachments {
            clauses.push("m.has_attachments != 0".to_owned());
            has_extra_filter = true;
        }
        if spec.filter_security {
            clauses.push(
                "(m.phishing_warning != 0 OR m.scan_state IN ('Malicious','Suspicious','Unscanned'))"
                    .to_owned(),
            );
            has_extra_filter = true;
        }
        if let Some(ref tag) = spec.active_tag {
            clauses.push("m.tags_json LIKE ?".to_owned());
            values.push(format!("%\"{tag}\"%").into());
            has_extra_filter = true;
        }
        if !spec.sender_domains.is_empty() {
            let mut dom_ors = Vec::with_capacity(spec.sender_domains.len());
            for dom in &spec.sender_domains {
                dom_ors.push("lower(m.sender_address) LIKE ?".to_owned());
                values.push(format!("%@{}", dom.to_ascii_lowercase()).into());
            }
            clauses.push(format!("({})", dom_ors.join(" OR ")));
            has_extra_filter = true;
        }
        if let Some(ref uids) = spec.server_uid_filter {
            if uids.is_empty() {
                clauses.push("0 = 1".to_owned());
            } else {
                let capped: Vec<u32> = uids.iter().copied().take(500).collect();
                let ph = std::iter::repeat_n("?", capped.len())
                    .collect::<Vec<_>>()
                    .join(",");
                clauses.push(format!("m.uid IN ({ph})"));
                for u in capped {
                    values.push(i64::from(u).into());
                }
            }
            has_extra_filter = true;
        }
        if let Some(from_q) = parsed.from {
            clauses.push("(m.sender_address LIKE ? OR m.sender_name LIKE ?)".to_owned());
            let pat = format!("%{from_q}%");
            values.push(pat.clone().into());
            values.push(pat.into());
            has_extra_filter = true;
        }
        if let Some(to_q) = parsed.to {
            clauses.push("m.recipients_json LIKE ?".to_owned());
            values.push(format!("%{to_q}%").into());
            has_extra_filter = true;
        }
        if parsed.has_attachment {
            clauses.push("m.has_attachments != 0".to_owned());
            has_extra_filter = true;
        }
        if let Some(before_ms) = parsed.before_ms {
            clauses.push("m.date_epoch_ms < ?".to_owned());
            values.push(before_ms.into());
            has_extra_filter = true;
        }
        if let Some(after_ms) = parsed.after_ms {
            clauses.push("m.date_epoch_ms > ?".to_owned());
            values.push(after_ms.into());
            has_extra_filter = true;
        }

        let join_fts = if let Some(fts_expr) = parsed.fts_match {
            clauses.push("messages_fts MATCH ?".to_owned());
            values.push(fts_expr.into());
            has_extra_filter = true;
            "JOIN messages_fts ON messages_fts.rowid = m.rowid"
        } else {
            ""
        };
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        Ok((
            join_fts.to_owned(),
            where_sql,
            values,
            unified_inbox_ids,
            has_extra_filter,
        ))
    }

    /// Returns exact matching row count for `uniform_list` virtual scrollbar sizing (no 5,000 cap).
    pub fn count_messages_filtered(&self, spec: &MessageListQuerySpec) -> Result<usize, String> {
        let (join_fts, where_sql, values, _, _) = self.build_message_list_where(spec)?;
        let sql = if spec.group_by_thread {
            format!("SELECT COUNT(DISTINCT m.thread_id) FROM messages m {join_fts} {where_sql}")
        } else {
            format!("SELECT COUNT(*) FROM messages m {join_fts} {where_sql}")
        };
        let refs: Vec<&dyn rusqlite::ToSql> =
            values.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let count: i64 = self
            .conn
            .query_row(&sql, refs.as_slice(), |r| r.get(0))
            .map_err(|e| format!("count_messages_filtered failed: {e}"))?;
        Ok(count.max(0) as usize)
    }

    /// Fetches one lightweight page of rows using a deferred join on `rowid` so even deep
    /// offsets (`OFFSET 200,000`) scan only compact covering index entries.
    /// Multi-account Unified Inbox uses a K-way Top-N `UNION ALL` index merge to avoid
    /// sorting all inbox rows in a temporary B-Tree.
    pub fn fetch_message_page(
        &self,
        spec: &MessageListQuerySpec,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<MessageListItem>, String> {
        let page_cap = limit.clamp(1, 512);
        let (join_fts, where_sql, mut values, unified_inbox_ids, has_extra_filter) =
            self.build_message_list_where(spec)?;

        let (sql, final_values) = if spec.group_by_thread {
            values.push((page_cap as i64).into());
            values.push((offset as i64).into());
            (
                format!(
                    "SELECT m.id, m.account_id, m.folder_id, m.uid, m.thread_id, p.cnt,
                            m.subject, m.sender_name, m.sender_address, m.date_epoch_ms,
                            m.time_label, m.date_group, m.preview, m.tags_json,
                            m.unread, m.starred, m.has_attachments, m.phishing_warning,
                            (m.raw_blob_uuid IS NOT NULL)
                     FROM (
                         SELECT MAX(m.rowid) AS _rid, MAX(m.date_epoch_ms) AS _dt, COUNT(*) AS cnt
                         FROM messages m
                         {join_fts}
                         {where_sql}
                         GROUP BY m.thread_id
                         ORDER BY _dt DESC, _rid DESC
                         LIMIT ? OFFSET ?
                     ) p
                     JOIN messages m ON m.rowid = p._rid
                     ORDER BY p._dt DESC, p._rid DESC"
                ),
                values,
            )
        } else if matches!(&unified_inbox_ids, Some(ids) if !has_extra_filter && join_fts.is_empty() && ids.len() >= 2 && ids.len() <= 16 && offset.saturating_add(page_cap) <= 2_048) {
            let inbox_ids = unified_inbox_ids.as_deref().unwrap_or(&[]);
            let (kway_sql, kway_vals) =
                Self::build_kway_inbox_subquery(inbox_ids, page_cap, offset);
            (
                format!(
                    "SELECT m.id, m.account_id, m.folder_id, m.uid, m.thread_id, 1,
                            m.subject, m.sender_name, m.sender_address, m.date_epoch_ms,
                            m.time_label, m.date_group, m.preview, m.tags_json,
                            m.unread, m.starred, m.has_attachments, m.phishing_warning,
                            (m.raw_blob_uuid IS NOT NULL)
                     FROM ({kway_sql}) p
                     JOIN messages m ON m.rowid = p._rid
                     ORDER BY p._dt DESC, p._id DESC"
                ),
                kway_vals,
            )
        } else {
            values.push((page_cap as i64).into());
            values.push((offset as i64).into());
            (
                format!(
                    "SELECT m.id, m.account_id, m.folder_id, m.uid, m.thread_id, 1,
                            m.subject, m.sender_name, m.sender_address, m.date_epoch_ms,
                            m.time_label, m.date_group, m.preview, m.tags_json,
                            m.unread, m.starred, m.has_attachments, m.phishing_warning,
                            (m.raw_blob_uuid IS NOT NULL)
                     FROM (
                         SELECT m.rowid AS _rid
                         FROM messages m
                         {join_fts}
                         {where_sql}
                         ORDER BY m.date_epoch_ms DESC, m.id DESC
                         LIMIT ? OFFSET ?
                     ) p
                     JOIN messages m ON m.rowid = p._rid
                     ORDER BY m.date_epoch_ms DESC, m.id DESC"
                ),
                values,
            )
        };

        let refs: Vec<&dyn rusqlite::ToSql> =
            final_values.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("prepare fetch_message_page: {e}"))?;
        let rows = stmt
            .query_map(refs.as_slice(), |r| {
                Ok(MessageListItem {
                    id: r.get(0)?,
                    account_id: r.get(1)?,
                    folder_id: r.get(2)?,
                    uid: r.get::<_, Option<i64>>(3)?.and_then(|v| u32::try_from(v).ok()),
                    thread_id: r.get(4)?,
                    thread_count: r.get::<_, i64>(5)?.max(1) as u32,
                    subject: r.get(6)?,
                    sender_name: r.get(7)?,
                    sender_address: r.get(8)?,
                    date_epoch_ms: r.get(9)?,
                    time_label: r.get(10)?,
                    date_group: r.get(11)?,
                    preview: r.get(12)?,
                    tags_json: r.get(13)?,
                    unread: r.get::<_, i64>(14)? != 0,
                    starred: r.get::<_, i64>(15)? != 0,
                    has_attachments: r.get::<_, i64>(16)? != 0,
                    phishing_warning: r.get::<_, i64>(17)? != 0,
                    has_raw_blob: r.get::<_, i64>(18)? != 0,
                })
            })
            .map_err(|e| format!("query fetch_message_page: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row fetch_message_page: {e}"))?);
        }
        Ok(out)
    }

    /// Returns only message IDs across `[start, end_inclusive]` for cross-page Shift+Click selection.
    pub fn list_message_ids_in_range(
        &self,
        spec: &MessageListQuerySpec,
        start: usize,
        end_inclusive: usize,
    ) -> Result<Vec<String>, String> {
        let (lo, hi) = if start <= end_inclusive {
            (start, end_inclusive)
        } else {
            (end_inclusive, start)
        };
        let len = hi.saturating_sub(lo).saturating_add(1).min(5_000);
        let (join_fts, where_sql, mut values, _, _) = self.build_message_list_where(spec)?;
        values.push((len as i64).into());
        values.push((lo as i64).into());
        let sql = format!(
            "SELECT m.id FROM messages m {join_fts} {where_sql}
             ORDER BY m.date_epoch_ms DESC, m.id DESC
             LIMIT ? OFFSET ?"
        );
        let refs: Vec<&dyn rusqlite::ToSql> =
            values.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| format!("prepare list_message_ids_in_range: {e}"))?;
        let rows = stmt
            .query_map(refs.as_slice(), |r| r.get::<_, String>(0))
            .map_err(|e| format!("query list_message_ids_in_range: {e}"))?;
        let mut out = Vec::with_capacity(len);
        for item in rows {
            out.push(item.map_err(|e| format!("row list_message_ids_in_range: {e}"))?);
        }
        Ok(out)
    }

    /// Flushes all WAL frames into the main encrypted SQLCipher database and truncates
    /// the `-wal` file so a direct file copy produces a transactionally consistent snapshot.
    pub fn checkpoint_wal_truncate(&self) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| format!("PRAGMA wal_checkpoint(TRUNCATE) failed: {e}"))
    }

    /// Runs `PRAGMA optimize;` during explicit cache maintenance.
    pub fn optimize_stats(&self) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA optimize;")
            .map_err(|e| format!("PRAGMA optimize failed: {e}"))
    }

    pub fn add_remote_whitelist_rule(&self, rule: &RemoteWhitelistRule) -> Result<(), String> {
        if rule.sender_key.trim().is_empty() || rule.resource_origin.trim().is_empty() {
            return Err("composite whitelist requires both sender_key and resource_origin".to_owned());
        }
        self.conn
            .execute(
                "INSERT INTO remote_content_whitelist (id, sender_key, resource_origin, is_shared_cdn, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(sender_key, resource_origin) DO UPDATE SET
                    is_shared_cdn=excluded.is_shared_cdn, created_at_ms=excluded.created_at_ms",
                params![
                    rule.id,
                    rule.sender_key.to_ascii_lowercase(),
                    rule.resource_origin.to_ascii_lowercase(),
                    i64::from(rule.is_shared_cdn),
                    rule.created_at_ms,
                ],
            )
            .map_err(|e| format!("insert remote_content_whitelist failed: {e}"))?;
        Ok(())
    }

    pub fn is_remote_origin_allowed(
        &self,
        sender_key: &str,
        resource_origin: &str,
    ) -> Result<bool, String> {
        if sender_key.trim().is_empty() || resource_origin.trim().is_empty() {
            return Ok(false);
        }
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM remote_content_whitelist
                 WHERE sender_key = ?1 AND resource_origin = ?2
                 LIMIT 1",
                params![
                    sender_key.to_ascii_lowercase(),
                    resource_origin.to_ascii_lowercase()
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("query remote_content_whitelist failed: {e}"))?;
        Ok(exists.is_some())
    }

    pub fn list_remote_whitelist_rules(&self) -> Result<Vec<RemoteWhitelistRule>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, sender_key, resource_origin, is_shared_cdn, created_at_ms
                 FROM remote_content_whitelist ORDER BY created_at_ms DESC",
            )
            .map_err(|e| format!("prepare list_remote_whitelist_rules: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(RemoteWhitelistRule {
                    id: row.get(0)?,
                    sender_key: row.get(1)?,
                    resource_origin: row.get(2)?,
                    is_shared_cdn: row.get::<_, i64>(3)? != 0,
                    created_at_ms: row.get(4)?,
                })
            })
            .map_err(|e| format!("query list_remote_whitelist_rules: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_remote_whitelist_rules: {e}"))?);
        }
        Ok(out)
    }

    pub fn remove_remote_whitelist_rule(&self, id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "DELETE FROM remote_content_whitelist WHERE id = ?1",
                params![id],
            )
            .map_err(|e| format!("delete remote_content_whitelist failed: {e}"))?;
        Ok(())
    }

    pub fn clear_outbound_ledger(&self) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM outbound_ledger", [])
            .map_err(|e| format!("clear outbound_ledger failed: {e}"))?;
        Ok(())
    }

    /// Re-indexes a message's contentless FTS5 row with Stage 1 extracted plain body text.
    pub fn update_message_body_fts(&self, message_id: &str, body_plain: &str) -> Result<(), String> {
        let row_data: Option<(i64, String, String, String)> = self
            .conn
            .query_row(
                "SELECT rowid, subject, sender_name, sender_address FROM messages WHERE id = ?1",
                params![message_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("lookup message for body fts failed: {e}"))?;
        let Some((rowid, subject, sender_name, sender_address)) = row_data else {
            return Ok(());
        };
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin body fts tx failed: {e}"))?;
        tx.execute("DELETE FROM messages_fts WHERE rowid = ?1", params![rowid])
            .map_err(|e| format!("delete old body fts failed: {e}"))?;
        let subj_tok = cjk_bigram_tokens(&subject).join(" ");
        let sender_tok = cjk_bigram_tokens(&format!("{sender_name} {sender_address}")).join(" ");
        let body_tok = cjk_bigram_tokens(body_plain).join(" ");
        tx.execute(
            "INSERT INTO messages_fts (rowid, subject_tokens, sender_tokens, body_tokens)
             VALUES (?1, ?2, ?3, ?4)",
            params![rowid, subj_tok, sender_tok, body_tok],
        )
        .map_err(|e| format!("insert body fts failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit body fts failed: {e}"))?;
        Ok(())
    }

    /// Repairs any stored message `subject` or `sender_name` still containing raw RFC 2047
    /// encoded words (`=?...?=`) and refreshes their FTS5 index rows.
    pub fn repair_encoded_headers<F>(&self, decode: F) -> Result<usize, String>
    where
        F: Fn(&str) -> String,
    {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT rowid, id, subject, sender_name, sender_address
                 FROM messages
                 WHERE subject LIKE '%=?%' OR sender_name LIKE '%=?%'",
            )
            .map_err(|e| format!("prepare repair_encoded_headers failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| format!("query repair_encoded_headers failed: {e}"))?;
        let mut updates = Vec::new();
        for row in rows {
            let (rowid, id, subject, sender_name, sender_address) =
                row.map_err(|e| format!("read repair_encoded_headers row failed: {e}"))?;
            let new_subject = decode(&subject);
            let new_sender = decode(&sender_name);
            if new_subject != subject || new_sender != sender_name {
                updates.push((rowid, id, new_subject, new_sender, sender_address));
            }
        }
        drop(stmt);
        if updates.is_empty() {
            return Ok(0);
        }
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin repair_encoded_headers tx failed: {e}"))?;
        for (rowid, id, new_subject, new_sender, sender_address) in &updates {
            let old_body: String = tx
                .query_row(
                    "SELECT body_tokens FROM messages_fts WHERE rowid = ?1",
                    params![rowid],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None)
                .unwrap_or_default();
            tx.execute(
                "UPDATE messages SET subject = ?1, sender_name = ?2 WHERE id = ?3",
                params![new_subject, new_sender, id],
            )
            .map_err(|e| format!("update repaired header failed: {e}"))?;
            tx.execute("DELETE FROM messages_fts WHERE rowid = ?1", params![rowid])
                .map_err(|e| format!("delete repaired fts row failed: {e}"))?;
            let subj_tok = cjk_bigram_tokens(new_subject).join(" ");
            let sender_tok =
                cjk_bigram_tokens(&format!("{new_sender} {sender_address}")).join(" ");
            tx.execute(
                "INSERT INTO messages_fts (rowid, subject_tokens, sender_tokens, body_tokens)
                 VALUES (?1, ?2, ?3, ?4)",
                params![rowid, subj_tok, sender_tok, old_body],
            )
            .map_err(|e| format!("insert repaired fts row failed: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("commit repair_encoded_headers tx failed: {e}"))?;
        Ok(updates.len())
    }

    /// Moves a message to `target_folder_id` and updates folder counts; returns the previous `folder_id`.
    pub fn move_message_to_folder(
        &self,
        message_id: &str,
        target_folder_id: &str,
    ) -> Result<Option<String>, String> {
        let prev: Option<String> = self
            .conn
            .query_row(
                "SELECT folder_id FROM messages WHERE id = ?1",
                params![message_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("lookup source folder failed: {e}"))?;
        let Some(old_folder_id) = prev else {
            return Ok(None);
        };
        if old_folder_id == target_folder_id {
            return Ok(Some(old_folder_id));
        }

        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin move tx failed: {e}"))?;
        tx.execute(
            "UPDATE messages SET folder_id = ?2 WHERE id = ?1",
            params![message_id, target_folder_id],
        )
        .map_err(|e| format!("update message folder failed: {e}"))?;
        for fid in [&old_folder_id, target_folder_id] {
            tx.execute(
                "UPDATE folders SET
                    total_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1),
                    unread_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1 AND unread = 1)
                 WHERE id = ?1",
                params![fid],
            )
            .map_err(|e| format!("recompute folder counts during move failed: {e}"))?;
        }
        tx.commit().map_err(|e| format!("commit move tx failed: {e}"))?;
        Ok(Some(old_folder_id))
    }

    /// Sets read/unread flag on a message and updates its parent folder unread counter.
    pub fn set_message_unread(&self, message_id: &str, unread: bool) -> Result<(), String> {
        let folder_id: Option<String> = self
            .conn
            .query_row(
                "SELECT folder_id FROM messages WHERE id = ?1",
                params![message_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("lookup unread folder failed: {e}"))?;
        let Some(fid) = folder_id else {
            return Ok(());
        };
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin unread tx failed: {e}"))?;
        tx.execute(
            "UPDATE messages SET unread = ?2 WHERE id = ?1",
            params![message_id, i64::from(unread)],
        )
        .map_err(|e| format!("update message unread failed: {e}"))?;
        tx.execute(
            "UPDATE folders SET unread_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?1 AND unread = 1) WHERE id = ?1",
            params![fid],
        )
        .map_err(|e| format!("update folder unread count failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit unread tx failed: {e}"))?;
        Ok(())
    }

    /// Toggles a label tag inside `messages.tags_json`.
    pub fn toggle_message_tag(&self, message_id: &str, tag: &str) -> Result<Vec<String>, String> {
        let raw_opt: Option<String> = self
            .conn
            .query_row(
                "SELECT tags_json FROM messages WHERE id = ?1",
                params![message_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("load tags_json failed: {e}"))?;
        let Some(raw) = raw_opt else {
            return Ok(Vec::new());
        };
        let mut tags: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
        if let Some(pos) = tags.iter().position(|t| t.eq_ignore_ascii_case(tag)) {
            tags.remove(pos);
        } else {
            tags.push(tag.to_owned());
        }
        let encoded = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_owned());
        self.conn
            .execute(
                "UPDATE messages SET tags_json = ?2 WHERE id = ?1",
                params![message_id, encoded],
            )
            .map_err(|e| format!("update tags_json failed: {e}"))?;
        Ok(tags)
    }

    /// Reads cached distinct sender domains for `account_id` from `account_sender_domains` (O(D), sub-ms).
    pub fn list_known_contact_domains_cached(
        &self,
        account_id: &str,
    ) -> Result<std::collections::HashSet<String>, String> {
        let mut out = std::collections::HashSet::new();
        let mut stmt = self
            .conn
            .prepare("SELECT domain FROM account_sender_domains WHERE account_id = ?1")
            .map_err(|e| format!("prepare cached sender domains: {e}"))?;
        let mut rows = stmt
            .query(params![account_id])
            .map_err(|e| format!("query cached sender domains: {e}"))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("next cached sender domain: {e}"))?
        {
            let dom: String = row.get(0).map_err(|e| format!("read cached domain: {e}"))?;
            if !dom.is_empty() {
                out.insert(dom);
            }
        }
        Ok(out)
    }

    /// Streams all `(account_id, domain)` pairs from `messages` for one-time background backfill.
    pub fn scan_all_sender_domains(&self) -> Result<Vec<(String, String)>, String> {
        let mut seen = std::collections::HashSet::new();
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT account_id, sender_address FROM messages")
            .map_err(|e| format!("prepare scan_all_sender_domains: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("query scan_all_sender_domains: {e}"))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("next scan_all_sender_domains: {e}"))?
        {
            let aid: String = row.get(0).map_err(|e| format!("read account_id: {e}"))?;
            let addr: String = row.get(1).map_err(|e| format!("read sender_address: {e}"))?;
            if let Some(dom) = extract_sender_domain(&addr) {
                seen.insert((aid, dom));
            }
        }
        Ok(seen.into_iter().collect())
    }

    /// Commits backfilled sender domains in one short transaction and sets `sender_domains_v1_ready`.
    pub fn apply_backfilled_sender_domains(
        &self,
        pairs: &[(String, String)],
    ) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin sender_domains backfill tx: {e}"))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT OR IGNORE INTO account_sender_domains (account_id, domain)
                     VALUES (?1, ?2)",
                )
                .map_err(|e| format!("prepare sender_domains backfill insert: {e}"))?;
            for (aid, dom) in pairs {
                stmt.execute(params![aid, dom])
                    .map_err(|e| format!("exec sender_domains backfill insert: {e}"))?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO app_settings (key, value_json, updated_at_ms)
             VALUES ('sender_domains_v1_ready', '1', 0)",
            [],
        )
        .map_err(|e| format!("mark sender_domains_v1_ready: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit sender_domains backfill tx: {e}"))?;
        Ok(())
    }

    /// Collects lowercased known domains for `account_id` to highlight new external recipients.
    /// Uses `account_sender_domains` when backfilled; falls back to legacy scan on un-migrated DBs.
    pub fn list_known_contact_domains(
        &self,
        account_id: &str,
    ) -> Result<std::collections::HashSet<String>, String> {
        if self.has_app_flag("sender_domains_v1_ready").unwrap_or(false) {
            return self.list_known_contact_domains_cached(account_id);
        }
        let mut out = std::collections::HashSet::new();
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT sender_address FROM messages WHERE account_id = ?1")
            .map_err(|e| format!("prepare known sender domains: {e}"))?;
        let mut rows = stmt
            .query(params![account_id])
            .map_err(|e| format!("query known sender domains: {e}"))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("next known sender domain: {e}"))?
        {
            let addr: String = row.get(0).map_err(|e| format!("read addr: {e}"))?;
            if let Some(dom) = extract_sender_domain(&addr) {
                out.insert(dom);
            }
        }
        Ok(out)
    }

    /// Inserts or updates a draft header record (`drafts` table).
    pub fn upsert_draft(&self, draft: &DraftRecord) -> Result<(), String> {
        let mode_str = match draft.body_mode {
            ComposeBodyMode::PlainText => "PlainText",
            ComposeBodyMode::Markdown => "Markdown",
        };
        self.conn
            .execute(
                "INSERT INTO drafts (
                    id, account_id, reply_to_message_id, in_reply_to, references_header,
                    to_json, cc_json, bcc_json, subject, body_mode, body_blob_uuid,
                    attachments_json, utc_date, strip_exif_default, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(id) DO UPDATE SET
                    account_id=excluded.account_id,
                    reply_to_message_id=excluded.reply_to_message_id,
                    in_reply_to=excluded.in_reply_to,
                    references_header=excluded.references_header,
                    to_json=excluded.to_json,
                    cc_json=excluded.cc_json,
                    bcc_json=excluded.bcc_json,
                    subject=excluded.subject,
                    body_mode=excluded.body_mode,
                    body_blob_uuid=excluded.body_blob_uuid,
                    attachments_json=excluded.attachments_json,
                    utc_date=excluded.utc_date,
                    strip_exif_default=excluded.strip_exif_default,
                    updated_at_ms=excluded.updated_at_ms",
                params![
                    draft.id,
                    draft.account_id,
                    draft.reply_to_message_id,
                    draft.in_reply_to,
                    draft.references_header,
                    draft.to_json,
                    draft.cc_json,
                    draft.bcc_json,
                    draft.subject,
                    mode_str,
                    draft.body_blob_uuid,
                    draft.attachments_json,
                    i64::from(draft.utc_date),
                    i64::from(draft.strip_exif_default),
                    draft.updated_at_ms,
                ],
            )
            .map_err(|e| format!("upsert_draft failed: {e}"))?;
        Ok(())
    }

    pub fn list_drafts(&self, account_id: Option<&str>) -> Result<Vec<DraftRecord>, String> {
        let sql = if account_id.is_some() {
            "SELECT id, account_id, reply_to_message_id, in_reply_to, references_header,
                    to_json, cc_json, bcc_json, subject, body_mode, body_blob_uuid,
                    attachments_json, utc_date, strip_exif_default, updated_at_ms
             FROM drafts WHERE account_id = ?1 ORDER BY updated_at_ms DESC"
        } else {
            "SELECT id, account_id, reply_to_message_id, in_reply_to, references_header,
                    to_json, cc_json, bcc_json, subject, body_mode, body_blob_uuid,
                    attachments_json, utc_date, strip_exif_default, updated_at_ms
             FROM drafts ORDER BY updated_at_ms DESC"
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("prepare list_drafts: {e}"))?;
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<DraftRecord> {
            let mode_raw: String = row.get(9)?;
            Ok(DraftRecord {
                id: row.get(0)?,
                account_id: row.get(1)?,
                reply_to_message_id: row.get(2)?,
                in_reply_to: row.get(3)?,
                references_header: row.get(4)?,
                to_json: row.get(5)?,
                cc_json: row.get(6)?,
                bcc_json: row.get(7)?,
                subject: row.get(8)?,
                body_mode: if mode_raw == "PlainText" {
                    ComposeBodyMode::PlainText
                } else {
                    ComposeBodyMode::Markdown
                },
                body_blob_uuid: row.get(10)?,
                attachments_json: row.get(11)?,
                utc_date: row.get::<_, i64>(12)? != 0,
                strip_exif_default: row.get::<_, i64>(13)? != 0,
                updated_at_ms: row.get(14)?,
            })
        };
        let mut out = Vec::new();
        if let Some(aid) = account_id {
            let rows = stmt
                .query_map(params![aid], map_row)
                .map_err(|e| format!("query list_drafts: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("row list_drafts: {e}"))?);
            }
        } else {
            let rows = stmt
                .query_map([], map_row)
                .map_err(|e| format!("query list_drafts: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("row list_drafts: {e}"))?);
            }
        }
        Ok(out)
    }

    pub fn delete_draft(&self, draft_id: &str) -> Result<Option<(String, String)>, String> {
        let row: Option<(String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT account_id, body_blob_uuid FROM drafts WHERE id = ?1",
                params![draft_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("lookup delete_draft failed: {e}"))?;
        self.conn
            .execute("DELETE FROM drafts WHERE id = ?1", params![draft_id])
            .map_err(|e| format!("delete_draft failed: {e}"))?;
        Ok(row.and_then(|(acct, u)| u.map(|uuid| (acct, uuid))))
    }

    /// Collects all live non-quarantine blob references across `messages`, `attachments`,
    /// `drafts`, and `outbound_queue` for main-DB-driven migration and GC.
    pub fn list_all_live_blob_refs(&self) -> Result<Vec<crate::blob_store::BlobRefRecord>, String> {
        use crate::blob_store::{BlobKind, BlobRefRecord};
        let mut out = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT account_id, raw_blob_uuid FROM messages WHERE raw_blob_uuid IS NOT NULL")
                .map_err(|e| format!("prepare live message refs: {e}"))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| format!("query live message refs: {e}"))?;
            for item in rows {
                let (account_id, uuid) = item.map_err(|e| format!("row live message ref: {e}"))?;
                out.push(BlobRefRecord {
                    account_id,
                    kind_tag: BlobKind::RawMessage.tag_id(),
                    uuid,
                });
            }
        }
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT m.account_id, a.blob_uuid
                     FROM attachments a
                     JOIN messages m ON a.message_id = m.id
                     WHERE a.blob_uuid IS NOT NULL AND a.quarantined = 0",
                )
                .map_err(|e| format!("prepare live attachment refs: {e}"))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| format!("query live attachment refs: {e}"))?;
            for item in rows {
                let (account_id, uuid) = item.map_err(|e| format!("row live attachment ref: {e}"))?;
                out.push(BlobRefRecord {
                    account_id,
                    kind_tag: BlobKind::Attachment.tag_id(),
                    uuid,
                });
            }
        }
        {
            let mut stmt = self
                .conn
                .prepare("SELECT account_id, body_blob_uuid FROM drafts WHERE body_blob_uuid IS NOT NULL")
                .map_err(|e| format!("prepare live draft refs: {e}"))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| format!("query live draft refs: {e}"))?;
            for item in rows {
                let (account_id, uuid) = item.map_err(|e| format!("row live draft ref: {e}"))?;
                out.push(BlobRefRecord {
                    account_id,
                    kind_tag: BlobKind::Draft.tag_id(),
                    uuid,
                });
            }
        }
        {
            let mut stmt = self
                .conn
                .prepare("SELECT account_id, raw_blob_uuid FROM outbound_queue WHERE raw_blob_uuid IS NOT NULL")
                .map_err(|e| format!("prepare live outbound refs: {e}"))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| format!("query live outbound refs: {e}"))?;
            for item in rows {
                let (account_id, uuid) = item.map_err(|e| format!("row live outbound ref: {e}"))?;
                out.push(BlobRefRecord {
                    account_id,
                    kind_tag: BlobKind::RawMessage.tag_id(),
                    uuid,
                });
            }
        }
        Ok(out)
    }

    pub fn save_app_settings(
        &self,
        settings: &AppSettingsRecord,
        updated_at_ms: i64,
    ) -> Result<(), String> {
        let json = serde_json::to_string(settings)
            .map_err(|e| format!("serialize app_settings failed: {e}"))?;
        self.conn
            .execute(
                "INSERT INTO app_settings (key, value_json, updated_at_ms)
                 VALUES ('global', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET
                    value_json=excluded.value_json,
                    updated_at_ms=excluded.updated_at_ms",
                params![json, updated_at_ms],
            )
            .map_err(|e| format!("save_app_settings failed: {e}"))?;
        Ok(())
    }

    pub fn load_app_settings(&self) -> Result<AppSettingsRecord, String> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM app_settings WHERE key = 'global'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("load_app_settings failed: {e}"))?;
        match raw {
            Some(json) => serde_json::from_str(&json)
                .map_err(|e| format!("parse app_settings failed: {e}")),
            None => Ok(AppSettingsRecord::default()),
        }
    }

    pub fn store_pgp_key(
        &self,
        oauth_key: &SecretKey,
        rec: &PgpKeyRecord,
        secret_json_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        let sealed = match secret_json_bytes {
            Some(plain) => {
                let aad = format!("tmail:pgp:v1:{}", rec.fingerprint_hex);
                Some(seal_raw_secret(oauth_key, aad.as_bytes(), plain)?)
            }
            None => None,
        };
        let (nonce, ciphertext) = match sealed {
            Some(s) => (Some(s.nonce), Some(s.ciphertext)),
            None => (None, None),
        };
        self.conn
            .execute(
                "INSERT INTO pgp_keys (
                     id, account_id, email, fingerprint_hex, algorithm,
                     public_key_armor, secret_nonce, secret_ciphertext, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(fingerprint_hex) DO UPDATE SET
                     account_id=excluded.account_id,
                     email=excluded.email,
                     algorithm=excluded.algorithm,
                     public_key_armor=excluded.public_key_armor,
                     secret_nonce=COALESCE(excluded.secret_nonce, pgp_keys.secret_nonce),
                     secret_ciphertext=COALESCE(excluded.secret_ciphertext, pgp_keys.secret_ciphertext)",
                params![
                    rec.id,
                    rec.account_id,
                    rec.email.trim().to_ascii_lowercase(),
                    rec.fingerprint_hex,
                    rec.algorithm,
                    rec.public_key_armor,
                    nonce,
                    ciphertext,
                    rec.created_at_ms,
                ],
            )
            .map_err(|e| format!("store_pgp_key failed: {e}"))?;
        Ok(())
    }

    pub fn list_pgp_keys(&self) -> Result<Vec<PgpKeyRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, email, fingerprint_hex, algorithm,
                        public_key_armor, secret_ciphertext IS NOT NULL, created_at_ms
                 FROM pgp_keys ORDER BY created_at_ms DESC",
            )
            .map_err(|e| format!("prepare list_pgp_keys: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PgpKeyRecord {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    email: row.get(2)?,
                    fingerprint_hex: row.get(3)?,
                    algorithm: row.get(4)?,
                    public_key_armor: row.get(5)?,
                    has_private_key: row.get::<_, i64>(6)? != 0,
                    created_at_ms: row.get(7)?,
                })
            })
            .map_err(|e| format!("query list_pgp_keys: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_pgp_keys: {e}"))?);
        }
        Ok(out)
    }

    pub fn load_pgp_secret_bytes(
        &self,
        oauth_key: &SecretKey,
        fingerprint_hex: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
        type SealedPairRow = (Option<Vec<u8>>, Option<Vec<u8>>);
        let row: Option<SealedPairRow> = self
            .conn
            .query_row(
                "SELECT secret_nonce, secret_ciphertext FROM pgp_keys WHERE fingerprint_hex = ?1",
                params![fingerprint_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("load_pgp_secret_bytes query failed: {e}"))?;
        let Some((Some(nonce), Some(ciphertext))) = row else {
            return Ok(None);
        };
        let aad = format!("tmail:pgp:v1:{fingerprint_hex}");
        open_raw_secret(oauth_key, aad.as_bytes(), &SealedSecretRecord { nonce, ciphertext })
            .map(Some)
    }

    pub fn delete_pgp_key(&self, key_id: &str) -> Result<bool, String> {
        let deleted = self
            .conn
            .execute("DELETE FROM pgp_keys WHERE id = ?1", params![key_id])
            .map_err(|e| format!("delete_pgp_key failed: {e}"))?;
        Ok(deleted > 0)
    }

    pub fn store_smime_cert(
        &self,
        oauth_key: &SecretKey,
        rec: &SmimeCertRecord,
        secret_json_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        let (nonce, ciphertext) = if let Some(raw_secret) = secret_json_bytes {
            let aad = format!("tmail:smime:v1:{}", rec.fingerprint_sha256);
            let sealed = seal_raw_secret(oauth_key, aad.as_bytes(), raw_secret)?;
            (Some(sealed.nonce), Some(sealed.ciphertext))
        } else {
            (None, None)
        };
        self.conn
            .execute(
                "INSERT INTO smime_certs
                    (id, account_id, email, subject_cn, issuer_cn, serial_hex,
                     fingerprint_sha256, algorithm, cert_pem, secret_nonce,
                     secret_ciphertext, not_before_ms, not_after_ms, trusted, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(fingerprint_sha256) DO UPDATE SET
                    email = excluded.email,
                    subject_cn = excluded.subject_cn,
                    issuer_cn = excluded.issuer_cn,
                    cert_pem = excluded.cert_pem,
                    trusted = excluded.trusted,
                    secret_nonce = COALESCE(excluded.secret_nonce, smime_certs.secret_nonce),
                    secret_ciphertext = COALESCE(excluded.secret_ciphertext, smime_certs.secret_ciphertext)",
                params![
                    rec.id,
                    rec.account_id,
                    rec.email.to_ascii_lowercase(),
                    rec.subject_cn,
                    rec.issuer_cn,
                    rec.serial_hex,
                    rec.fingerprint_sha256,
                    rec.algorithm,
                    rec.cert_pem,
                    nonce,
                    ciphertext,
                    rec.not_before_ms,
                    rec.not_after_ms,
                    i64::from(rec.trusted),
                    rec.created_at_ms,
                ],
            )
            .map_err(|e| format!("store_smime_cert failed: {e}"))?;
        Ok(())
    }

    pub fn list_smime_certs(&self) -> Result<Vec<SmimeCertRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, email, subject_cn, issuer_cn, serial_hex,
                        fingerprint_sha256, algorithm, cert_pem,
                        secret_ciphertext IS NOT NULL, not_before_ms, not_after_ms,
                        trusted, created_at_ms
                 FROM smime_certs ORDER BY created_at_ms DESC",
            )
            .map_err(|e| format!("prepare list_smime_certs: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SmimeCertRecord {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    email: row.get(2)?,
                    subject_cn: row.get(3)?,
                    issuer_cn: row.get(4)?,
                    serial_hex: row.get(5)?,
                    fingerprint_sha256: row.get(6)?,
                    algorithm: row.get(7)?,
                    cert_pem: row.get(8)?,
                    has_private_key: row.get::<_, i64>(9)? != 0,
                    not_before_ms: row.get(10)?,
                    not_after_ms: row.get(11)?,
                    trusted: row.get::<_, i64>(12)? != 0,
                    created_at_ms: row.get(13)?,
                })
            })
            .map_err(|e| format!("query list_smime_certs: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_smime_certs: {e}"))?);
        }
        Ok(out)
    }

    pub fn load_smime_secret_bytes(
        &self,
        oauth_key: &SecretKey,
        fingerprint_sha256: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
        type SealedPairRow = (Option<Vec<u8>>, Option<Vec<u8>>);
        let row: Option<SealedPairRow> = self
            .conn
            .query_row(
                "SELECT secret_nonce, secret_ciphertext FROM smime_certs WHERE fingerprint_sha256 = ?1",
                params![fingerprint_sha256],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("load_smime_secret_bytes query failed: {e}"))?;
        let Some((Some(nonce), Some(ciphertext))) = row else {
            return Ok(None);
        };
        let aad = format!("tmail:smime:v1:{fingerprint_sha256}");
        open_raw_secret(oauth_key, aad.as_bytes(), &SealedSecretRecord { nonce, ciphertext })
            .map(Some)
    }

    pub fn delete_smime_cert(&self, cert_id: &str) -> Result<bool, String> {
        let deleted = self
            .conn
            .execute("DELETE FROM smime_certs WHERE id = ?1", params![cert_id])
            .map_err(|e| format!("delete_smime_cert failed: {e}"))?;
        Ok(deleted > 0)
    }

    pub fn record_spam_training_tokens(
        &mut self,
        tokens: &[String],
        is_spam: bool,
    ) -> Result<SpamModelStats, String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("begin spam train tx: {e}"))?;
        let (ds, dh) = if is_spam { (1i64, 0i64) } else { (0i64, 1i64) };
        tx.execute(
            "INSERT INTO spam_meta (id, total_spam_docs, total_ham_docs)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               total_spam_docs = total_spam_docs + excluded.total_spam_docs,
               total_ham_docs = total_ham_docs + excluded.total_ham_docs",
            params![ds, dh],
        )
        .map_err(|e| format!("update spam_meta: {e}"))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO spam_tokens (token, spam_count, ham_count)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(token) DO UPDATE SET
                       spam_count = spam_count + excluded.spam_count,
                       ham_count = ham_count + excluded.ham_count",
                )
                .map_err(|e| format!("prepare spam_tokens: {e}"))?;
            for tok in tokens {
                stmt.execute(params![tok, ds, dh])
                    .map_err(|e| format!("upsert spam_token: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit spam train tx: {e}"))?;
        self.load_spam_model_stats()
    }

    pub fn lookup_spam_token_counts(
        &self,
        tokens: &[String],
    ) -> Result<HashMap<String, (u64, u64)>, String> {
        let mut out = HashMap::new();
        let mut stmt = self
            .conn
            .prepare("SELECT spam_count, ham_count FROM spam_tokens WHERE token = ?1")
            .map_err(|e| format!("prepare lookup_spam_token_counts: {e}"))?;
        for tok in tokens {
            if let Some((sc, hc)) = stmt
                .query_row(params![tok], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })
                .optional()
                .map_err(|e| format!("query spam token: {e}"))?
            {
                out.insert(tok.clone(), (sc.max(0) as u64, hc.max(0) as u64));
            }
        }
        Ok(out)
    }

    pub fn load_spam_model_stats(&self) -> Result<SpamModelStats, String> {
        let meta: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT total_spam_docs, total_ham_docs FROM spam_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("query spam_meta: {e}"))?;
        let vocab: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM spam_tokens", [], |r| r.get(0))
            .map_err(|e| format!("count spam_tokens: {e}"))?;
        let (total_spam_docs, total_ham_docs) = meta.unwrap_or((0, 0));
        Ok(SpamModelStats {
            total_spam_docs: total_spam_docs.max(0) as u64,
            total_ham_docs: total_ham_docs.max(0) as u64,
            vocab_size: vocab.max(0) as u64,
        })
    }

    pub fn reset_spam_model(&mut self) -> Result<(), String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("begin reset_spam_model: {e}"))?;
        tx.execute("DELETE FROM spam_tokens", [])
            .map_err(|e| format!("clear spam_tokens: {e}"))?;
        tx.execute("DELETE FROM spam_meta", [])
            .map_err(|e| format!("clear spam_meta: {e}"))?;
        tx.commit().map_err(|e| format!("commit reset_spam_model: {e}"))?;
        Ok(())
    }

    pub fn upsert_spam_rule(&self, rule: &SpamRuleRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO spam_rules (id, kind, pattern, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(kind, pattern) DO UPDATE SET
                   created_at_ms = excluded.created_at_ms",
                params![
                    rule.id,
                    rule.kind.as_str(),
                    rule.pattern.trim().to_ascii_lowercase(),
                    rule.created_at_ms,
                ],
            )
            .map_err(|e| format!("upsert_spam_rule failed: {e}"))?;
        Ok(())
    }

    pub fn list_spam_rules(&self) -> Result<Vec<SpamRuleRecord>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, kind, pattern, created_at_ms FROM spam_rules ORDER BY created_at_ms DESC")
            .map_err(|e| format!("prepare list_spam_rules: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let kind_raw: String = row.get(1)?;
                Ok((
                    row.get::<_, String>(0)?,
                    kind_raw,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| format!("query list_spam_rules: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            let (id, kind_raw, pattern, created_at_ms) =
                item.map_err(|e| format!("row list_spam_rules: {e}"))?;
            if let Some(kind) = SpamRuleKind::parse(&kind_raw) {
                out.push(SpamRuleRecord {
                    id,
                    kind,
                    pattern,
                    created_at_ms,
                });
            }
        }
        Ok(out)
    }

    pub fn delete_spam_rule(&self, rule_id: &str) -> Result<bool, String> {
        let deleted = self
            .conn
            .execute("DELETE FROM spam_rules WHERE id = ?1", params![rule_id])
            .map_err(|e| format!("delete_spam_rule failed: {e}"))?;
        Ok(deleted > 0)
    }

    pub fn upsert_jmap_endpoint(&self, ep: &JmapEndpointRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO jmap_endpoints
                    (account_id, session_url, api_url, download_url, upload_url, primary_account_id, username, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(account_id) DO UPDATE SET
                    session_url = excluded.session_url,
                    api_url = excluded.api_url,
                    download_url = excluded.download_url,
                    upload_url = excluded.upload_url,
                    primary_account_id = excluded.primary_account_id,
                    username = excluded.username,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    ep.account_id,
                    ep.session_url,
                    ep.api_url,
                    ep.download_url,
                    ep.upload_url,
                    ep.primary_account_id,
                    ep.username,
                    ep.updated_at_ms,
                ],
            )
            .map_err(|e| format!("upsert_jmap_endpoint failed: {e}"))?;
        Ok(())
    }

    pub fn get_jmap_endpoint(&self, account_id: &str) -> Result<Option<JmapEndpointRecord>, String> {
        self.conn
            .query_row(
                "SELECT account_id, session_url, api_url, download_url, upload_url, primary_account_id, username, updated_at_ms
                 FROM jmap_endpoints WHERE account_id = ?1",
                params![account_id],
                |row| {
                    Ok(JmapEndpointRecord {
                        account_id: row.get(0)?,
                        session_url: row.get(1)?,
                        api_url: row.get(2)?,
                        download_url: row.get(3)?,
                        upload_url: row.get(4)?,
                        primary_account_id: row.get(5)?,
                        username: row.get(6)?,
                        updated_at_ms: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("get_jmap_endpoint failed: {e}"))
    }

    pub fn list_jmap_endpoints(&self) -> Result<Vec<JmapEndpointRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, session_url, api_url, download_url, upload_url, primary_account_id, username, updated_at_ms
                 FROM jmap_endpoints ORDER BY updated_at_ms DESC",
            )
            .map_err(|e| format!("prepare list_jmap_endpoints: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(JmapEndpointRecord {
                    account_id: row.get(0)?,
                    session_url: row.get(1)?,
                    api_url: row.get(2)?,
                    download_url: row.get(3)?,
                    upload_url: row.get(4)?,
                    primary_account_id: row.get(5)?,
                    username: row.get(6)?,
                    updated_at_ms: row.get(7)?,
                })
            })
            .map_err(|e| format!("query list_jmap_endpoints: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_jmap_endpoints: {e}"))?);
        }
        Ok(out)
    }

    pub fn upsert_sync_cursor(&self, cursor: &SyncCursorRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO sync_cursors
                    (account_id, protocol, mailbox_state, email_state, last_sync_ms,
                     consecutive_failures, backoff_until_ms, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(account_id) DO UPDATE SET
                    protocol = excluded.protocol,
                    mailbox_state = excluded.mailbox_state,
                    email_state = excluded.email_state,
                    last_sync_ms = excluded.last_sync_ms,
                    consecutive_failures = excluded.consecutive_failures,
                    backoff_until_ms = excluded.backoff_until_ms,
                    last_error = excluded.last_error",
                params![
                    cursor.account_id,
                    cursor.protocol.as_str(),
                    cursor.mailbox_state,
                    cursor.email_state,
                    cursor.last_sync_ms,
                    i64::from(cursor.consecutive_failures),
                    cursor.backoff_until_ms,
                    cursor.last_error,
                ],
            )
            .map_err(|e| format!("upsert_sync_cursor failed: {e}"))?;
        Ok(())
    }

    pub fn get_sync_cursor(&self, account_id: &str) -> Result<Option<SyncCursorRecord>, String> {
        self.conn
            .query_row(
                "SELECT account_id, protocol, mailbox_state, email_state, last_sync_ms,
                        consecutive_failures, backoff_until_ms, last_error
                 FROM sync_cursors WHERE account_id = ?1",
                params![account_id],
                |row| {
                    let proto_raw: String = row.get(1)?;
                    Ok(SyncCursorRecord {
                        account_id: row.get(0)?,
                        protocol: AccountProtocol::parse(&proto_raw),
                        mailbox_state: row.get(2)?,
                        email_state: row.get(3)?,
                        last_sync_ms: row.get(4)?,
                        consecutive_failures: row.get::<_, i64>(5)?.max(0) as u32,
                        backoff_until_ms: row.get(6)?,
                        last_error: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("get_sync_cursor failed: {e}"))
    }

    pub fn list_sync_cursors(&self) -> Result<Vec<SyncCursorRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, protocol, mailbox_state, email_state, last_sync_ms,
                        consecutive_failures, backoff_until_ms, last_error
                 FROM sync_cursors ORDER BY last_sync_ms DESC",
            )
            .map_err(|e| format!("prepare list_sync_cursors: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let proto_raw: String = row.get(1)?;
                Ok(SyncCursorRecord {
                    account_id: row.get(0)?,
                    protocol: AccountProtocol::parse(&proto_raw),
                    mailbox_state: row.get(2)?,
                    email_state: row.get(3)?,
                    last_sync_ms: row.get(4)?,
                    consecutive_failures: row.get::<_, i64>(5)?.max(0) as u32,
                    backoff_until_ms: row.get(6)?,
                    last_error: row.get(7)?,
                })
            })
            .map_err(|e| format!("query list_sync_cursors: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_sync_cursors: {e}"))?);
        }
        Ok(out)
    }

    pub fn is_vault_initialized(&self) -> Result<bool, String> {
        let hit: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM app_settings WHERE key = 'vault_initialized' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("query is_vault_initialized failed: {e}"))?;
        Ok(hit.is_some())
    }

    pub fn mark_vault_initialized(&self) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO app_settings (key, value_json, updated_at_ms)
                 VALUES ('vault_initialized', 'true', 0)",
                [],
            )
            .map_err(|e| format!("mark_vault_initialized failed: {e}"))?;
        Ok(())
    }

    pub fn has_app_flag(&self, key: &str) -> Result<bool, String> {
        let hit: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM app_settings WHERE key = ?1 LIMIT 1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("query has_app_flag({key}) failed: {e}"))?;
        Ok(hit.is_some())
    }

    pub fn set_app_flag(&self, key: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO app_settings (key, value_json, updated_at_ms)
                 VALUES (?1, '1', 0)",
                params![key],
            )
            .map_err(|e| format!("set_app_flag({key}) failed: {e}"))?;
        Ok(())
    }

    pub fn update_account_profile(
        &self,
        account_id: &str,
        label: &str,
        color_index: u16,
    ) -> Result<bool, String> {
        let clean_label = label.trim();
        let updated = if clean_label.is_empty() {
            self.conn.execute(
                "UPDATE accounts SET color_index = ?1 WHERE id = ?2",
                params![i64::from(color_index % 12), account_id],
            )
        } else {
            self.conn.execute(
                "UPDATE accounts SET label = ?1, color_index = ?2 WHERE id = ?3",
                params![clean_label, i64::from(color_index % 12), account_id],
            )
        }
        .map_err(|e| format!("update_account_profile failed: {e}"))?;
        Ok(updated > 0)
    }

    pub fn list_sync_failures(
        &self,
        account_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SyncFailureRecord>, String> {
        let cap = limit.clamp(1, 200) as i64;
        let (sql, scoped) = match account_id {
            Some(_) => (
                "SELECT id, account_id, folder_id, uid, error_kind, attempts, next_retry_at_ms, last_error
                 FROM sync_failures WHERE account_id = ?1 ORDER BY next_retry_at_ms DESC LIMIT ?2",
                true,
            ),
            None => (
                "SELECT id, account_id, folder_id, uid, error_kind, attempts, next_retry_at_ms, last_error
                 FROM sync_failures ORDER BY next_retry_at_ms DESC LIMIT ?1",
                false,
            ),
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("prepare list_sync_failures: {e}"))?;
        let rows = if scoped {
            stmt.query_map(params![account_id.unwrap_or_default(), cap], map_sync_failure_row)
        } else {
            stmt.query_map(params![cap], map_sync_failure_row)
        }
        .map_err(|e| format!("query list_sync_failures: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_sync_failures: {e}"))?);
        }
        Ok(out)
    }

    /// Transactionally deletes an account, purges its contentless FTS5 entries, cascades
    /// dependent tables, marks the vault initialized, and returns encrypted blob UUIDs to unlink.
    pub fn delete_account_cascade(&self, account_id: &str) -> Result<DeletedAccountBlobs, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("begin delete_account_cascade tx: {e}"))?;
        let mut result = DeletedAccountBlobs::default();
        let mut rowids: Vec<i64> = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT rowid, raw_blob_uuid FROM messages WHERE account_id = ?1")
                .map_err(|e| format!("prepare account message blobs: {e}"))?;
            let rows = stmt
                .query_map(params![account_id], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?))
                })
                .map_err(|e| format!("query account message blobs: {e}"))?;
            for item in rows {
                let (rowid, raw_uuid) =
                    item.map_err(|e| format!("row account message blobs: {e}"))?;
                rowids.push(rowid);
                if let Some(u) = raw_uuid {
                    result.raw_mail_uuids.push(u);
                }
            }
        }
        result.deleted_messages = rowids.len();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT a.blob_uuid FROM attachments a
                     JOIN messages m ON a.message_id = m.id
                     WHERE m.account_id = ?1 AND a.blob_uuid IS NOT NULL",
                )
                .map_err(|e| format!("prepare account attachment blobs: {e}"))?;
            let rows = stmt
                .query_map(params![account_id], |r| r.get::<_, String>(0))
                .map_err(|e| format!("query account attachment blobs: {e}"))?;
            for item in rows {
                result
                    .attachment_uuids
                    .push(item.map_err(|e| format!("row attachment blob: {e}"))?);
            }
        }
        {
            let mut stmt = tx
                .prepare(
                    "SELECT body_blob_uuid FROM drafts WHERE account_id = ?1 AND body_blob_uuid IS NOT NULL",
                )
                .map_err(|e| format!("prepare account draft blobs: {e}"))?;
            let rows = stmt
                .query_map(params![account_id], |r| r.get::<_, String>(0))
                .map_err(|e| format!("query account draft blobs: {e}"))?;
            for item in rows {
                result
                    .draft_uuids
                    .push(item.map_err(|e| format!("row draft blob: {e}"))?);
            }
        }
        {
            let mut stmt = tx
                .prepare("SELECT raw_blob_uuid FROM outbound_queue WHERE account_id = ?1")
                .map_err(|e| format!("prepare account outbound blobs: {e}"))?;
            let rows = stmt
                .query_map(params![account_id], |r| r.get::<_, String>(0))
                .map_err(|e| format!("query account outbound blobs: {e}"))?;
            for item in rows {
                result
                    .raw_mail_uuids
                    .push(item.map_err(|e| format!("row outbound blob: {e}"))?);
            }
        }

        for rowid in rowids {
            tx.execute("DELETE FROM messages_fts WHERE rowid = ?1", params![rowid])
                .map_err(|e| format!("delete messages_fts row for account failed: {e}"))?;
        }
        tx.execute("DELETE FROM accounts WHERE id = ?1", params![account_id])
            .map_err(|e| format!("delete account row failed: {e}"))?;
        tx.execute(
            "INSERT OR REPLACE INTO app_settings (key, value_json, updated_at_ms)
             VALUES ('vault_initialized', 'true', 0)",
            [],
        )
        .map_err(|e| format!("mark vault_initialized in delete tx failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit delete_account_cascade failed: {e}"))?;
        Ok(result)
    }

    pub fn upsert_account_identity(&self, rec: &AccountIdentityRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO account_identities (account_id, aliases_json, signature_text, signature_enabled, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_id) DO UPDATE SET
                   aliases_json = excluded.aliases_json,
                   signature_text = excluded.signature_text,
                   signature_enabled = excluded.signature_enabled,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    rec.account_id,
                    rec.aliases_json,
                    rec.signature_text,
                    if rec.signature_enabled { 1i64 } else { 0i64 },
                    rec.updated_at_ms,
                ],
            )
            .map_err(|e| format!("upsert_account_identity failed: {e}"))?;
        Ok(())
    }

    pub fn get_account_identity(
        &self,
        account_id: &str,
    ) -> Result<Option<AccountIdentityRecord>, String> {
        self.conn
            .query_row(
                "SELECT account_id, aliases_json, signature_text, signature_enabled, updated_at_ms
                 FROM account_identities WHERE account_id = ?1",
                params![account_id],
                |r| {
                    Ok(AccountIdentityRecord {
                        account_id: r.get(0)?,
                        aliases_json: r.get(1)?,
                        signature_text: r.get(2)?,
                        signature_enabled: r.get::<_, i64>(3)? != 0,
                        updated_at_ms: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("get_account_identity failed: {e}"))
    }

    pub fn list_account_identities(&self) -> Result<Vec<AccountIdentityRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, aliases_json, signature_text, signature_enabled, updated_at_ms
                 FROM account_identities",
            )
            .map_err(|e| format!("prepare list_account_identities: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AccountIdentityRecord {
                    account_id: r.get(0)?,
                    aliases_json: r.get(1)?,
                    signature_text: r.get(2)?,
                    signature_enabled: r.get::<_, i64>(3)? != 0,
                    updated_at_ms: r.get(4)?,
                })
            })
            .map_err(|e| format!("query list_account_identities: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_account_identities: {e}"))?);
        }
        Ok(out)
    }

    pub fn insert_mail_filter_rule(&self, rule: &MailFilterRuleRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO mail_filter_rules
                 (id, account_id, name, enabled, match_from, match_subject, require_attachment, action_kind, action_value, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    rule.id,
                    rule.account_id,
                    rule.name,
                    if rule.enabled { 1i64 } else { 0i64 },
                    rule.match_from,
                    rule.match_subject,
                    if rule.require_attachment { 1i64 } else { 0i64 },
                    rule.action_kind.as_str(),
                    rule.action_value,
                    rule.created_at_ms,
                ],
            )
            .map_err(|e| format!("insert_mail_filter_rule failed: {e}"))?;
        Ok(())
    }

    pub fn list_mail_filter_rules(&self) -> Result<Vec<MailFilterRuleRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, name, enabled, match_from, match_subject, require_attachment, action_kind, action_value, created_at_ms
                 FROM mail_filter_rules ORDER BY created_at_ms ASC, id ASC",
            )
            .map_err(|e| format!("prepare list_mail_filter_rules: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let kind_raw: String = r.get(7)?;
                Ok(MailFilterRuleRecord {
                    id: r.get(0)?,
                    account_id: r.get(1)?,
                    name: r.get(2)?,
                    enabled: r.get::<_, i64>(3)? != 0,
                    match_from: r.get(4)?,
                    match_subject: r.get(5)?,
                    require_attachment: r.get::<_, i64>(6)? != 0,
                    action_kind: MailFilterActionKind::from_db(&kind_raw),
                    action_value: r.get(8)?,
                    created_at_ms: r.get(9)?,
                })
            })
            .map_err(|e| format!("query list_mail_filter_rules: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_mail_filter_rules: {e}"))?);
        }
        Ok(out)
    }

    pub fn set_mail_filter_rule_enabled(&self, rule_id: &str, enabled: bool) -> Result<bool, String> {
        let changed = self
            .conn
            .execute(
                "UPDATE mail_filter_rules SET enabled = ?2 WHERE id = ?1",
                params![rule_id, if enabled { 1i64 } else { 0i64 }],
            )
            .map_err(|e| format!("set_mail_filter_rule_enabled failed: {e}"))?;
        Ok(changed > 0)
    }

    pub fn delete_mail_filter_rule(&self, rule_id: &str) -> Result<bool, String> {
        let changed = self
            .conn
            .execute("DELETE FROM mail_filter_rules WHERE id = ?1", params![rule_id])
            .map_err(|e| format!("delete_mail_filter_rule failed: {e}"))?;
        Ok(changed > 0)
    }
}

struct ParsedSearchQuery {
    from: Option<String>,
    to: Option<String>,
    has_attachment: bool,
    before_ms: Option<i64>,
    after_ms: Option<i64>,
    fts_match: Option<String>,
}

fn parse_search_query(raw: &str) -> ParsedSearchQuery {
    let mut from = None;
    let mut to = None;
    let mut has_attachment = false;
    let mut before_ms = None;
    let mut after_ms = None;
    let mut free_terms = Vec::new();

    for part in raw.split_whitespace() {
        if let Some(v) = part.strip_prefix("from:") {
            if !v.is_empty() {
                from = Some(v.to_owned());
            }
        } else if let Some(v) = part.strip_prefix("to:") {
            if !v.is_empty() {
                to = Some(v.to_owned());
            }
        } else if part.eq_ignore_ascii_case("has:attachment") {
            has_attachment = true;
        } else if let Some(v) = part.strip_prefix("before:") {
            if let Ok(ts) = v.parse::<i64>() {
                before_ms = Some(ts);
            }
        } else if let Some(v) = part.strip_prefix("after:") {
            if let Ok(ts) = v.parse::<i64>() {
                after_ms = Some(ts);
            }
        } else {
            free_terms.push(part);
        }
    }

    let fts_match = build_fts_match(&free_terms.join(" "));
    ParsedSearchQuery {
        from,
        to,
        has_attachment,
        before_ms,
        after_ms,
        fts_match,
    }
}

fn build_fts_match(text: &str) -> Option<String> {
    let tokens = cjk_bigram_tokens(text);
    if tokens.is_empty() {
        return None;
    }
    let has_cjk_bigram = tokens.iter().any(|t| t.chars().count() == 2 && !t.is_ascii());
    let mut query_terms = Vec::new();
    for tok in tokens {
        // When a contiguous >=2-char Han query produces 2-grams, require the bigrams
        // (and keep ASCII runs) so scattered single-char matches don't pollute long-word hits.
        let is_single_han = tok.chars().count() == 1 && !tok.is_ascii();
        if has_cjk_bigram && is_single_han {
            continue;
        }
        let escaped = tok.replace('"', "\"\"");
        query_terms.push(format!("\"{escaped}\""));
    }
    if query_terms.is_empty() {
        None
    } else {
        Some(query_terms.join(" AND "))
    }
}

fn map_message_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRecord> {
    let scan_raw: Option<String> = row.get(26)?;
    Ok(MessageRecord {
        id: row.get(0)?,
        account_id: row.get(1)?,
        folder_id: row.get(2)?,
        uid: row.get::<_, Option<i64>>(3)?.map(|v| v as u32),
        gm_msgid: row.get::<_, Option<i64>>(4)?.map(|v| v as u64),
        gm_thrid: row.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        message_id: row.get(6)?,
        in_reply_to: row.get(7)?,
        references_header: row.get(8)?,
        thread_id: row.get(9)?,
        subject: row.get(10)?,
        sender_name: row.get(11)?,
        sender_address: row.get(12)?,
        recipients_json: row.get(13)?,
        date_epoch_ms: row.get(14)?,
        time_label: row.get(15)?,
        date_group: row.get(16)?,
        preview: row.get(17)?,
        tags_json: row.get(18)?,
        spf_pass: row.get::<_, i64>(19)? != 0,
        dkim_pass: row.get::<_, i64>(20)? != 0,
        dmarc_pass: row.get::<_, i64>(21)? != 0,
        unread: row.get::<_, i64>(22)? != 0,
        starred: row.get::<_, i64>(23)? != 0,
        has_attachments: row.get::<_, i64>(24)? != 0,
        phishing_warning: row.get::<_, i64>(25)? != 0,
        scan_state: scan_raw.as_deref().map(parse_scan_state),
        mime_plan_version: row.get::<_, i64>(27)? as u32,
        mime_plan_json: row.get(28)?,
        raw_blob_uuid: row.get(29)?,
        reparse_version: row.get::<_, i64>(30)? as u32,
    })
}

fn sync_state_str(s: AccountSyncState) -> &'static str {
    match s {
        AccountSyncState::Synced => "Synced",
        AccountSyncState::Syncing => "Syncing",
        AccountSyncState::Offline => "Offline",
        AccountSyncState::NeedsReauth => "NeedsReauth",
    }
}

fn parse_sync_state(s: &str) -> AccountSyncState {
    match s {
        "Syncing" => AccountSyncState::Syncing,
        "Offline" => AccountSyncState::Offline,
        "NeedsReauth" => AccountSyncState::NeedsReauth,
        _ => AccountSyncState::Synced,
    }
}

fn folder_kind_str(k: FolderKind) -> &'static str {
    match k {
        FolderKind::Inbox => "Inbox",
        FolderKind::Starred => "Starred",
        FolderKind::Sent => "Sent",
        FolderKind::Archive => "Archive",
        FolderKind::Spam => "Spam",
        FolderKind::Trash => "Trash",
        FolderKind::Drafts => "Drafts",
        FolderKind::Custom => "Custom",
    }
}

fn parse_folder_kind(s: &str) -> FolderKind {
    match s {
        "Inbox" => FolderKind::Inbox,
        "Starred" => FolderKind::Starred,
        "Sent" => FolderKind::Sent,
        "Archive" => FolderKind::Archive,
        "Spam" => FolderKind::Spam,
        "Trash" => FolderKind::Trash,
        "Drafts" => FolderKind::Drafts,
        _ => FolderKind::Custom,
    }
}

fn scan_state_str(s: ScanState) -> &'static str {
    match s {
        ScanState::EngineVerifiedNoDetection => "EngineVerifiedNoDetection",
        ScanState::Infected => "Infected",
        ScanState::Suspicious => "Suspicious",
        ScanState::Unscanned => "Unscanned",
        ScanState::OsProtectionPresent => "OsProtectionPresent",
        ScanState::EngineUnavailable => "EngineUnavailable",
        ScanState::SignatureOutdated => "SignatureOutdated",
        ScanState::ScanError => "ScanError",
        ScanState::ExternalQuarantinedOrMissing => "ExternalQuarantinedOrMissing",
    }
}

fn parse_scan_state(s: &str) -> ScanState {
    match s {
        "EngineVerifiedNoDetection" => ScanState::EngineVerifiedNoDetection,
        "Infected" => ScanState::Infected,
        "Suspicious" => ScanState::Suspicious,
        "OsProtectionPresent" => ScanState::OsProtectionPresent,
        "EngineUnavailable" => ScanState::EngineUnavailable,
        "SignatureOutdated" => ScanState::SignatureOutdated,
        "ScanError" => ScanState::ScanError,
        "ExternalQuarantinedOrMissing" => ScanState::ExternalQuarantinedOrMissing,
        _ => ScanState::Unscanned,
    }
}

fn egress_cat_str(c: EgressCategory) -> &'static str {
    match c {
        EgressCategory::MailTransport => "MailTransport",
        EgressCategory::OAuth2 => "OAuth2",
        EgressCategory::RemoteImageProxy => "RemoteImageProxy",
        EgressCategory::ManualDkimDns => "ManualDkimDns",
        EgressCategory::ManualUpdateCheck => "ManualUpdateCheck",
        EgressCategory::CloudBackup => "CloudBackup",
        EgressCategory::DnsAndProxy => "DnsAndProxy",
    }
}

fn parse_egress_cat(s: &str) -> EgressCategory {
    match s {
        "OAuth2" => EgressCategory::OAuth2,
        "RemoteImageProxy" => EgressCategory::RemoteImageProxy,
        "ManualDkimDns" => EgressCategory::ManualDkimDns,
        "ManualUpdateCheck" => EgressCategory::ManualUpdateCheck,
        "CloudBackup" => EgressCategory::CloudBackup,
        "DnsAndProxy" => EgressCategory::DnsAndProxy,
        _ => EgressCategory::MailTransport,
    }
}

fn map_outbound_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboundQueueRecord> {
    let status_raw: String = row.get(8)?;
    Ok(OutboundQueueRecord {
        id: row.get(0)?,
        account_id: row.get(1)?,
        idempotency_key: row.get(2)?,
        from_address: row.get(3)?,
        recipients_json: row.get(4)?,
        subject: row.get(5)?,
        raw_blob_uuid: row.get(6)?,
        smtp_message_id: row.get(7)?,
        status: parse_outbound_status(&status_raw),
        send_after_ms: row.get(9)?,
        attempts: row.get::<_, i64>(10)? as u32,
        last_error: row.get(11)?,
        created_at_ms: row.get(12)?,
    })
}

fn tls_mode_str(m: TlsMode) -> &'static str {
    match m {
        TlsMode::ImplicitTls => "ImplicitTls",
        TlsMode::StartTls => "StartTls",
    }
}

fn parse_tls_mode(s: &str) -> TlsMode {
    match s {
        "StartTls" => TlsMode::StartTls,
        _ => TlsMode::ImplicitTls,
    }
}

fn auth_mode_str(m: AuthMode) -> &'static str {
    match m {
        AuthMode::OAuth2Pkce => "OAuth2Pkce",
        AuthMode::AppPassword => "AppPassword",
    }
}

fn parse_auth_mode(s: &str) -> AuthMode {
    match s {
        "OAuth2Pkce" => AuthMode::OAuth2Pkce,
        _ => AuthMode::AppPassword,
    }
}

fn outbound_status_str(s: OutboundSendStatus) -> &'static str {
    match s {
        OutboundSendStatus::DelayedUndo => "DelayedUndo",
        OutboundSendStatus::Ready => "Ready",
        OutboundSendStatus::Sending => "Sending",
        OutboundSendStatus::SentNeedsAppend => "SentNeedsAppend",
        OutboundSendStatus::Completed => "Completed",
        OutboundSendStatus::Cancelled => "Cancelled",
        OutboundSendStatus::Failed => "Failed",
    }
}

fn parse_outbound_status(s: &str) -> OutboundSendStatus {
    match s {
        "Ready" => OutboundSendStatus::Ready,
        "Sending" => OutboundSendStatus::Sending,
        "SentNeedsAppend" => OutboundSendStatus::SentNeedsAppend,
        "Completed" => OutboundSendStatus::Completed,
        "Cancelled" => OutboundSendStatus::Cancelled,
        "Failed" => OutboundSendStatus::Failed,
        _ => OutboundSendStatus::DelayedUndo,
    }
}

fn pending_kind_str(k: PendingActionKind) -> &'static str {
    match k {
        PendingActionKind::MarkRead => "MarkRead",
        PendingActionKind::MarkUnread => "MarkUnread",
        PendingActionKind::SetStarred => "SetStarred",
        PendingActionKind::MoveFolder => "MoveFolder",
        PendingActionKind::DeleteMessage => "DeleteMessage",
        PendingActionKind::SendDraft => "SendDraft",
    }
}

fn parse_pending_kind(s: &str) -> PendingActionKind {
    match s {
        "MarkUnread" => PendingActionKind::MarkUnread,
        "SetStarred" => PendingActionKind::SetStarred,
        "MoveFolder" => PendingActionKind::MoveFolder,
        "DeleteMessage" => PendingActionKind::DeleteMessage,
        "SendDraft" => PendingActionKind::SendDraft,
        _ => PendingActionKind::MarkRead,
    }
}

fn scan_severity_rank(st: ScanState) -> u8 {
    match st {
        ScanState::EngineVerifiedNoDetection => 1,
        ScanState::Unscanned => 2,
        ScanState::OsProtectionPresent => 3,
        ScanState::ExternalQuarantinedOrMissing => 4,
        ScanState::EngineUnavailable | ScanState::SignatureOutdated | ScanState::ScanError => 5,
        ScanState::Suspicious => 6,
        ScanState::Infected => 7,
    }
}

impl MailDatabase {
    // --- Contacts CRUD ---

    pub fn upsert_contact(&self, c: &ContactRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO contacts (
                    id, display_name, email, phone, organization, group_name, notes,
                    local_avatar_path, starred, created_at_ms, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ON CONFLICT(id) DO UPDATE SET
                    display_name=excluded.display_name,
                    email=excluded.email,
                    phone=excluded.phone,
                    organization=excluded.organization,
                    group_name=excluded.group_name,
                    notes=excluded.notes,
                    local_avatar_path=excluded.local_avatar_path,
                    starred=excluded.starred,
                    updated_at_ms=excluded.updated_at_ms",
                params![
                    c.id,
                    c.display_name,
                    c.email,
                    c.phone,
                    c.organization,
                    c.group_name,
                    c.notes,
                    c.local_avatar_path,
                    i64::from(c.starred),
                    c.created_at_ms,
                    c.updated_at_ms,
                ],
            )
            .map_err(|e| format!("upsert_contact failed: {e}"))?;
        Ok(())
    }

    pub fn list_contacts(
        &self,
        query: &str,
        starred_only: bool,
    ) -> Result<Vec<ContactRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, display_name, email, phone, organization, group_name, notes,
                        local_avatar_path, starred, created_at_ms, updated_at_ms
                 FROM contacts
                 ORDER BY starred DESC, LOWER(COALESCE(NULLIF(display_name, ''), email)) ASC",
            )
            .map_err(|e| format!("prepare list_contacts: {e}"))?;
        let q = query.trim().to_ascii_lowercase();
        let rows = stmt
            .query_map([], |row| {
                Ok(ContactRecord {
                    id: row.get(0)?,
                    display_name: row.get(1)?,
                    email: row.get(2)?,
                    phone: row.get(3)?,
                    organization: row.get(4)?,
                    group_name: row.get(5)?,
                    notes: row.get(6)?,
                    local_avatar_path: row.get(7)?,
                    starred: row.get::<_, i64>(8)? != 0,
                    created_at_ms: row.get(9)?,
                    updated_at_ms: row.get(10)?,
                })
            })
            .map_err(|e| format!("query list_contacts: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            let rec = item.map_err(|e| format!("row list_contacts: {e}"))?;
            if starred_only && !rec.starred {
                continue;
            }
            if !q.is_empty() {
                let hay = format!(
                    "{}\n{}\n{}\n{}\n{}",
                    rec.display_name, rec.email, rec.organization, rec.group_name, rec.phone
                )
                .to_ascii_lowercase();
                if !hay.contains(&q) {
                    continue;
                }
            }
            out.push(rec);
        }
        Ok(out)
    }

    pub fn delete_contact(&self, id: &str) -> Result<bool, String> {
        let changed = self
            .conn
            .execute("DELETE FROM contacts WHERE id = ?1", params![id])
            .map_err(|e| format!("delete_contact failed: {e}"))?;
        Ok(changed > 0)
    }

    pub fn list_contact_emails(&self) -> Result<std::collections::HashSet<String>, String> {
        let mut out = std::collections::HashSet::new();
        let mut stmt = self
            .conn
            .prepare("SELECT email FROM contacts WHERE email != ''")
            .map_err(|e| format!("prepare list_contact_emails: {e}"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| format!("query list_contact_emails: {e}"))?;
        for r in rows {
            let em = r.map_err(|e| format!("row list_contact_emails: {e}"))?;
            let low = em.trim().to_ascii_lowercase();
            if !low.is_empty() {
                out.insert(low);
            }
        }
        Ok(out)
    }

    /// Deduplicates and imports distinct message senders not yet stored in `contacts`.
    pub fn import_contacts_from_messages(
        &self,
        limit: usize,
        now_ms: i64,
    ) -> Result<usize, String> {
        let existing = self.list_contact_emails()?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT sender_name, sender_address FROM messages
                 WHERE sender_address != ''
                 ORDER BY date_epoch_ms DESC LIMIT ?1",
            )
            .map_err(|e| format!("prepare import_contacts_from_messages: {e}"))?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 5000) as i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| format!("query import_contacts_from_messages: {e}"))?;
        let mut seen = existing;
        let mut inserted = 0usize;
        for item in rows {
            let (name, addr) = item.map_err(|e| format!("row sender: {e}"))?;
            let clean_addr = addr.trim().to_ascii_lowercase();
            if clean_addr.is_empty() || !clean_addr.contains('@') || !seen.insert(clean_addr.clone()) {
                continue;
            }
            let display = if name.trim().is_empty() {
                addr.trim().to_owned()
            } else {
                name.trim().to_owned()
            };
            let id = format!("cnt-{}", uuid::Uuid::new_v4());
            self.upsert_contact(&ContactRecord {
                id,
                display_name: display,
                email: addr.trim().to_owned(),
                phone: String::new(),
                organization: String::new(),
                group_name: String::new(),
                notes: String::new(),
                local_avatar_path: None,
                starred: false,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            })?;
            inserted += 1;
        }
        Ok(inserted)
    }

    // --- Calendar Events CRUD ---

    pub fn upsert_calendar_event(&self, ev: &CalendarEventRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO calendar_events (
                    id, account_id, title, location, description,
                    start_epoch_ms, end_epoch_ms, all_day, color_index,
                    recurrence, reminder_minutes, reminder_fired_at_ms,
                    source_message_id, ics_uid, created_at_ms, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                ON CONFLICT(id) DO UPDATE SET
                    account_id=excluded.account_id,
                    title=excluded.title,
                    location=excluded.location,
                    description=excluded.description,
                    start_epoch_ms=excluded.start_epoch_ms,
                    end_epoch_ms=excluded.end_epoch_ms,
                    all_day=excluded.all_day,
                    color_index=excluded.color_index,
                    recurrence=excluded.recurrence,
                    reminder_minutes=excluded.reminder_minutes,
                    reminder_fired_at_ms=excluded.reminder_fired_at_ms,
                    source_message_id=excluded.source_message_id,
                    ics_uid=excluded.ics_uid,
                    updated_at_ms=excluded.updated_at_ms",
                params![
                    ev.id,
                    ev.account_id,
                    ev.title,
                    ev.location,
                    ev.description,
                    ev.start_epoch_ms,
                    ev.end_epoch_ms,
                    i64::from(ev.all_day),
                    i64::from(ev.color_index),
                    ev.recurrence.as_str(),
                    ev.reminder_minutes.map(i64::from),
                    ev.reminder_fired_at_ms,
                    ev.source_message_id,
                    ev.ics_uid,
                    ev.created_at_ms,
                    ev.updated_at_ms,
                ],
            )
            .map_err(|e| format!("upsert_calendar_event failed: {e}"))?;
        Ok(())
    }

    pub fn find_calendar_event_id_by_ics_uid(&self, ics_uid: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row(
                "SELECT id FROM calendar_events WHERE ics_uid = ?1 LIMIT 1",
                params![ics_uid],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("find_calendar_event_id_by_ics_uid failed: {e}"))
    }

    pub fn list_calendar_events(
        &self,
        range_start_ms: i64,
        range_end_ms: i64,
    ) -> Result<Vec<CalendarEventRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, title, location, description,
                        start_epoch_ms, end_epoch_ms, all_day, color_index,
                        recurrence, reminder_minutes, reminder_fired_at_ms,
                        source_message_id, ics_uid, created_at_ms, updated_at_ms
                 FROM calendar_events
                 WHERE (end_epoch_ms >= ?1 AND start_epoch_ms <= ?2)
                    OR (recurrence != 'None' AND start_epoch_ms <= ?2)
                 ORDER BY start_epoch_ms ASC",
            )
            .map_err(|e| format!("prepare list_calendar_events: {e}"))?;
        let rows = stmt
            .query_map(params![range_start_ms, range_end_ms], |row| {
                let rec_s: String = row.get(9)?;
                Ok(CalendarEventRecord {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    title: row.get(2)?,
                    location: row.get(3)?,
                    description: row.get(4)?,
                    start_epoch_ms: row.get(5)?,
                    end_epoch_ms: row.get(6)?,
                    all_day: row.get::<_, i64>(7)? != 0,
                    color_index: row.get::<_, i64>(8)? as u8,
                    recurrence: RecurrenceKind::from_db_str(&rec_s),
                    reminder_minutes: row.get::<_, Option<i64>>(10)?.map(|v| v.max(0) as u32),
                    reminder_fired_at_ms: row.get(11)?,
                    source_message_id: row.get(12)?,
                    ics_uid: row.get(13)?,
                    created_at_ms: row.get(14)?,
                    updated_at_ms: row.get(15)?,
                })
            })
            .map_err(|e| format!("query list_calendar_events: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("row list_calendar_events: {e}"))?);
        }
        Ok(out)
    }

    pub fn list_all_calendar_events(&self) -> Result<Vec<CalendarEventRecord>, String> {
        self.list_calendar_events(i64::MIN / 2, i64::MAX / 2)
    }

    pub fn delete_calendar_event(&self, id: &str) -> Result<bool, String> {
        let changed = self
            .conn
            .execute("DELETE FROM calendar_events WHERE id = ?1", params![id])
            .map_err(|e| format!("delete_calendar_event failed: {e}"))?;
        Ok(changed > 0)
    }

    pub fn list_due_calendar_reminders(
        &self,
        now_ms: i64,
    ) -> Result<Vec<CalendarEventRecord>, String> {
        let candidates = self.list_calendar_events(now_ms.saturating_sub(86_400_000), now_ms.saturating_add(7 * 86_400_000))?;
        let mut due = Vec::new();
        for ev in candidates {
            let Some(mins) = ev.reminder_minutes else {
                continue;
            };
            let lead_ms = (mins as i64).saturating_mul(60_000);
            if ev.recurrence == RecurrenceKind::None {
                let fire_at = ev.start_epoch_ms.saturating_sub(lead_ms);
                if fire_at <= now_ms
                    && ev.end_epoch_ms >= now_ms.saturating_sub(86_400_000)
                    && ev.reminder_fired_at_ms.is_none()
                {
                    due.push(ev);
                }
            } else {
                let occs = mail_core::presentation::expand_event_occurrences_in_range(
                    &ev,
                    now_ms.saturating_sub(3_600_000),
                    now_ms.saturating_add(lead_ms).saturating_add(60_000),
                    0,
                );
                if let Some(occ) = occs.into_iter().next() {
                    let fire_at = occ.start_ms.saturating_sub(lead_ms);
                    let already_fired = ev.reminder_fired_at_ms.is_some_and(|f| f >= fire_at);
                    if fire_at <= now_ms && !already_fired {
                        due.push(ev);
                    }
                }
            }
        }
        Ok(due)
    }

    pub fn mark_calendar_reminder_fired(&self, id: &str, fired_at_ms: i64) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE calendar_events SET reminder_fired_at_ms = ?2 WHERE id = ?1",
                params![id, fired_at_ms],
            )
            .map_err(|e| format!("mark_calendar_reminder_fired failed: {e}"))?;
        Ok(())
    }

    // --- Tasks CRUD ---

    pub fn upsert_task(&self, t: &TaskRecord) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO tasks (
                    id, account_id, title, notes, status, priority,
                    due_epoch_ms, reminder_epoch_ms, reminder_fired_at_ms,
                    tags_json, source_message_id, created_at_ms, updated_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                ON CONFLICT(id) DO UPDATE SET
                    account_id=excluded.account_id,
                    title=excluded.title,
                    notes=excluded.notes,
                    status=excluded.status,
                    priority=excluded.priority,
                    due_epoch_ms=excluded.due_epoch_ms,
                    reminder_epoch_ms=excluded.reminder_epoch_ms,
                    reminder_fired_at_ms=excluded.reminder_fired_at_ms,
                    tags_json=excluded.tags_json,
                    source_message_id=excluded.source_message_id,
                    updated_at_ms=excluded.updated_at_ms",
                params![
                    t.id,
                    t.account_id,
                    t.title,
                    t.notes,
                    t.status.as_str(),
                    t.priority.as_str(),
                    t.due_epoch_ms,
                    t.reminder_epoch_ms,
                    t.reminder_fired_at_ms,
                    t.tags_json,
                    t.source_message_id,
                    t.created_at_ms,
                    t.updated_at_ms,
                ],
            )
            .map_err(|e| format!("upsert_task failed: {e}"))?;
        Ok(())
    }

    pub fn list_tasks(
        &self,
        filter: TaskFilter,
        now_ms: i64,
        tz_offset_secs: i64,
    ) -> Result<Vec<TaskRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, account_id, title, notes, status, priority,
                        due_epoch_ms, reminder_epoch_ms, reminder_fired_at_ms,
                        tags_json, source_message_id, created_at_ms, updated_at_ms
                 FROM tasks
                 ORDER BY CASE status WHEN 'Done' THEN 1 ELSE 0 END ASC,
                          CASE priority WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END ASC,
                          COALESCE(due_epoch_ms, 9223372036854775807) ASC,
                          updated_at_ms DESC",
            )
            .map_err(|e| format!("prepare list_tasks: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let st_s: String = row.get(4)?;
                let pr_s: String = row.get(5)?;
                Ok(TaskRecord {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    title: row.get(2)?,
                    notes: row.get(3)?,
                    status: TaskStatus::from_db_str(&st_s),
                    priority: TaskPriority::from_db_str(&pr_s),
                    due_epoch_ms: row.get(6)?,
                    reminder_epoch_ms: row.get(7)?,
                    reminder_fired_at_ms: row.get(8)?,
                    tags_json: row.get(9)?,
                    source_message_id: row.get(10)?,
                    created_at_ms: row.get(11)?,
                    updated_at_ms: row.get(12)?,
                })
            })
            .map_err(|e| format!("query list_tasks: {e}"))?;
        let (ty, tm, td, _, _, _) =
            mail_core::presentation::epoch_ms_to_ymd_hms_offset(now_ms, tz_offset_secs);
        let today_start =
            mail_core::presentation::ymd_hms_to_epoch_ms(ty, tm, td, 0, 0, 0, tz_offset_secs);
        let today_end = today_start.saturating_add(86_400_000).saturating_sub(1);
        let mut out = Vec::new();
        for item in rows {
            let t = item.map_err(|e| format!("row list_tasks: {e}"))?;
            let keep = match filter {
                TaskFilter::AllOpen => t.status != TaskStatus::Done,
                TaskFilter::Today => {
                    t.status != TaskStatus::Done
                        && t.due_epoch_ms
                            .is_some_and(|d| d >= today_start && d <= today_end)
                }
                TaskFilter::Upcoming => {
                    t.status != TaskStatus::Done
                        && t.due_epoch_ms.is_some_and(|d| d > today_end)
                }
                TaskFilter::Overdue => {
                    t.status != TaskStatus::Done
                        && t.due_epoch_ms.is_some_and(|d| d < today_start)
                }
                TaskFilter::HighPriority => {
                    t.status != TaskStatus::Done && t.priority == TaskPriority::High
                }
                TaskFilter::Completed => t.status == TaskStatus::Done,
            };
            if keep {
                out.push(t);
            }
        }
        Ok(out)
    }

    pub fn toggle_task_done(&self, id: &str, now_ms: i64) -> Result<Option<TaskStatus>, String> {
        let cur: Option<String> = self
            .conn
            .query_row("SELECT status FROM tasks WHERE id = ?1", params![id], |r| r.get(0))
            .optional()
            .map_err(|e| format!("query task status: {e}"))?;
        let Some(cur_s) = cur else {
            return Ok(None);
        };
        let next = if TaskStatus::from_db_str(&cur_s) == TaskStatus::Done {
            TaskStatus::Todo
        } else {
            TaskStatus::Done
        };
        self.conn
            .execute(
                "UPDATE tasks SET status = ?2, updated_at_ms = ?3 WHERE id = ?1",
                params![id, next.as_str(), now_ms],
            )
            .map_err(|e| format!("toggle_task_done failed: {e}"))?;
        Ok(Some(next))
    }

    pub fn delete_task(&self, id: &str) -> Result<bool, String> {
        let changed = self
            .conn
            .execute("DELETE FROM tasks WHERE id = ?1", params![id])
            .map_err(|e| format!("delete_task failed: {e}"))?;
        Ok(changed > 0)
    }

    pub fn list_due_task_reminders(&self, now_ms: i64) -> Result<Vec<TaskRecord>, String> {
        let open = self.list_tasks(TaskFilter::AllOpen, now_ms, 0)?;
        Ok(open
            .into_iter()
            .filter(|t| {
                t.reminder_epoch_ms.is_some_and(|r| r <= now_ms)
                    && t.reminder_fired_at_ms.is_none()
            })
            .collect())
    }

    pub fn mark_task_reminder_fired(&self, id: &str, fired_at_ms: i64) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE tasks SET reminder_fired_at_ms = ?2 WHERE id = ?1",
                params![id, fired_at_ms],
            )
            .map_err(|e| format!("mark_task_reminder_fired failed: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_msg(id: &str, subject: &str, body_preview: &str) -> MessageRecord {
        MessageRecord {
            id: id.to_owned(),
            account_id: "acct-1".to_owned(),
            folder_id: "inbox".to_owned(),
            uid: Some(10),
            gm_msgid: None,
            gm_thrid: None,
            message_id: Some(format!("<{id}@example.invalid>")),
            in_reply_to: None,
            references_header: None,
            thread_id: format!("thr-{id}"),
            subject: subject.to_owned(),
            sender_name: "Elena Rostova".to_owned(),
            sender_address: "elena@partner.invalid".to_owned(),
            recipients_json: "[\"sec@corp.invalid\"]".to_owned(),
            date_epoch_ms: 1_700_000_000_000,
            time_label: "09:42".to_owned(),
            date_group: "Today".to_owned(),
            preview: body_preview.to_owned(),
            tags_json: "[]".to_owned(),
            spf_pass: true,
            dkim_pass: true,
            dmarc_pass: true,
            unread: true,
            starred: false,
            has_attachments: true,
            phishing_warning: false,
            scan_state: Some(ScanState::EngineVerifiedNoDetection),
            mime_plan_version: 1,
            mime_plan_json: Some("{\"version\":1,\"has_html\":true,\"has_plain\":true,\"parts\":[]}".to_owned()),
            raw_blob_uuid: None,
            reparse_version: 1,
        }
    }

    #[test]
    fn sqlcipher_encrypts_on_disk_supports_contentless_fts5_cjk_and_rejects_wrong_key() {
        let dir = std::env::temp_dir().join(format!("tmail-db-test-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("mail.db");
        let good_key = SecretKey::from_bytes([0x42; 32]);
        let wrong_key = SecretKey::from_bytes([0x99; 32]);

        {
            let db = MailDatabase::open_encrypted(&db_path, &good_key).expect("open encrypted db");
            db.upsert_account(&AccountRecord {
                id: "acct-1".to_owned(),
                label: "Work".to_owned(),
                email: "sec@corp.invalid".to_owned(),
                provider_id: "gmail".to_owned(),
                color_index: 0,
                sent_policy_override: None,
                sync_state: AccountSyncState::Synced,
                created_at_ms: 100,
            })
            .expect("upsert account");
            db.upsert_folder(&FolderRecord {
                id: "inbox".to_owned(),
                account_id: "acct-1".to_owned(),
                remote_name: "INBOX".to_owned(),
                label: "Inbox".to_owned(),
                kind: FolderKind::Inbox,
                uid_validity: 1,
                uid_next: 2,
                highest_modseq: 1,
                unread_count: 1,
                total_count: 1,
            })
            .expect("upsert folder");

            let secret_marker = "CONFIDENTIAL_PHASE1_SEARCH_TOKEN";
            let msg = sample_msg("m-1", "中文排版兼容性报告", "Preview text");
            db.upsert_message(&msg, &format!("正文包含 {secret_marker} 与 汉字检索测试"))
                .expect("upsert message + fts5");

            // Single Han char, 2-gram, long Chinese phrase, mixed ASCII+CJK, and operators
            assert_eq!(db.search_messages(None, None, "排", 10).unwrap().len(), 1);
            assert_eq!(db.search_messages(None, None, "排版", 10).unwrap().len(), 1);
            assert_eq!(db.search_messages(None, None, "排版兼容性", 10).unwrap().len(), 1);
            assert_eq!(db.search_messages(None, None, "汉字检索", 10).unwrap().len(), 1);
            assert_eq!(
                db.search_messages(None, None, "from:elena has:attachment 检索", 10)
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(
                db.search_messages(None, None, secret_marker, 10).unwrap().len(),
                1
            );

            // Idempotent pending action deduplication
            let act = PendingAction {
                id: "pa-1".to_owned(),
                account_id: "acct-1".to_owned(),
                message_id: "m-1".to_owned(),
                kind: PendingActionKind::MarkRead,
                payload_json: "{}".to_owned(),
                idempotency_key: "key-1".to_owned(),
                attempts: 0,
                created_at_ms: 200,
            };
            assert!(db.enqueue_pending_action(&act).unwrap());
            assert!(!db.enqueue_pending_action(&act).unwrap());

            // Contentless delete removes FTS5 tokens cleanly
            db.delete_message("m-1").expect("contentless delete");
            assert!(db.search_messages(None, None, "汉字检索", 10).unwrap().is_empty());
        }

        // Verify raw disk bytes contain zero plaintext email subject/body/markers.
        let disk_bytes = std::fs::read(&db_path).expect("read raw db bytes");
        assert!(!disk_bytes.windows(16).any(|w| w == b"CONFIDENTIAL_PHA"));
        assert!(
            MailDatabase::open_encrypted(&db_path, &wrong_key).is_err(),
            "opening SQLCipher db with wrong key must fail"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase2_uidvalidity_reset_preserves_pending_actions_and_outbound_undo() {
        let dir = std::env::temp_dir().join(format!("tmail-p2-db-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("tmail.db");
        let db_key = SecretKey::random().unwrap();
        let oauth_key = SecretKey::random().unwrap();

        let db = MailDatabase::open_encrypted(&db_path, &db_key).expect("open");
        db.upsert_account(&AccountRecord {
            id: "acct-1".to_owned(),
            label: "Work".to_owned(),
            email: "u@example.invalid".to_owned(),
            provider_id: "gmail".to_owned(),
            color_index: 0,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 1,
        })
        .unwrap();
        db.upsert_folder(&FolderRecord {
            id: "inbox".to_owned(),
            account_id: "acct-1".to_owned(),
            remote_name: "INBOX".to_owned(),
            label: "Inbox".to_owned(),
            kind: FolderKind::Inbox,
            uid_validity: 100,
            uid_next: 55,
            highest_modseq: 9,
            unread_count: 1,
            total_count: 1,
        })
        .unwrap();
        db.upsert_message(&sample_msg("m-1", "Thread root", "Body"), "Body")
            .unwrap();
        db.enqueue_pending_action(&PendingAction {
            id: "pa-keep".to_owned(),
            account_id: "acct-1".to_owned(),
            message_id: "m-1".to_owned(),
            kind: PendingActionKind::MarkRead,
            payload_json: "{}".to_owned(),
            idempotency_key: "idem-keep".to_owned(),
            attempts: 0,
            created_at_ms: 5,
        })
        .unwrap();

        let out_item = OutboundQueueRecord {
            id: "out-1".to_owned(),
            account_id: "acct-1".to_owned(),
            idempotency_key: "send-1".to_owned(),
            from_address: "u@example.invalid".to_owned(),
            recipients_json: "[\"r@example.invalid\"]".to_owned(),
            subject: "Hi".to_owned(),
            raw_blob_uuid: "00000000-0000-4000-8000-000000000001".to_owned(),
            smtp_message_id: "<rand@example.invalid>".to_owned(),
            status: OutboundSendStatus::DelayedUndo,
            send_after_ms: 10_000,
            attempts: 0,
            last_error: None,
            created_at_ms: 5_000,
        };
        assert!(db.enqueue_outbound(&out_item).unwrap());
        assert!(!db.enqueue_outbound(&out_item).unwrap());

        // UIDVALIDITY change clears old UIDs without dropping pending_actions or outbound_queue.
        let cleared = db.invalidate_folder_uids("inbox", 202).unwrap();
        assert_eq!(cleared, 1);
        assert_eq!(db.get_folder("inbox").unwrap().unwrap().uid_validity, 202);
        assert_eq!(db.list_pending_actions().unwrap().len(), 1);
        assert!(db.find_message_by_folder_uid("inbox", 10).unwrap().is_none());

        // Cancel within undo window succeeds and stops dispatch.
        assert!(db.cancel_outbound_if_delayed("out-1").unwrap());
        assert!(db.claim_due_outbound(20_000).unwrap().is_empty());

        // Encrypted credential storage roundtrips cleanly.
        db.store_account_secret(
            &oauth_key,
            "acct-1",
            &StoredAccountSecret::AppPassword {
                username: "u@example.invalid".to_owned(),
                password: "app-pass-secret".to_owned(),
            },
            100,
        )
        .unwrap();
        assert!(matches!(
            db.load_account_secret(&oauth_key, "acct-1").unwrap(),
            Some(StoredAccountSecret::AppPassword { .. })
        ));
        db.shrink_memory().unwrap();

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase4_attachment_audit_update_quarantine_list_and_delete() {
        let dir = std::env::temp_dir().join(format!("tmail-p4-db-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("p4.db");
        let db_key = SecretKey::from_bytes([0x66; 32]);
        let db = MailDatabase::open_encrypted(&db_path, &db_key).unwrap();

        db.upsert_account(&AccountRecord {
            id: "acct-p4".to_owned(),
            label: "P4".to_owned(),
            email: "p4@example.invalid".to_owned(),
            provider_id: "generic".to_owned(),
            color_index: 0,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 1,
        })
        .unwrap();
        db.upsert_folder(&FolderRecord {
            id: "inbox".to_owned(),
            account_id: "acct-p4".to_owned(),
            remote_name: "INBOX".to_owned(),
            label: "Inbox".to_owned(),
            kind: FolderKind::Inbox,
            uid_validity: 1,
            uid_next: 2,
            highest_modseq: 1,
            unread_count: 1,
            total_count: 1,
        })
        .unwrap();
        let mut msg = sample_msg("m-att", "Payload", "Body");
        msg.account_id = "acct-p4".to_owned();
        msg.has_attachments = true;
        db.upsert_message(&msg, "Body").unwrap();
        db.upsert_attachments(&[AttachmentRecord {
            id: "att-1".to_owned(),
            message_id: "m-att".to_owned(),
            part_id: "part-0".to_owned(),
            filename: "dropper.zip".to_owned(),
            mime_type: "application/zip".to_owned(),
            size_bytes: 68,
            has_bidi_override: false,
            scan_state: ScanState::Unscanned,
            blob_uuid: None,
            sha256_hex: None,
            quarantined: false,
            scan_engine: None,
            scan_signature_version: None,
            scan_threat_name: None,
            scan_detail: None,
            scanned_at_ms: None,
        }])
        .unwrap();

        db.update_attachment_scan_result(
            "att-1",
            ScanState::Infected,
            true,
            Some("00000000-0000-4000-8000-000000000099"),
            Some("deadbeef"),
            Some("ClamAV"),
            Some("1.4.3"),
            Some("Win.Test.EICAR_HDB-1"),
            Some("Quarantined by test"),
            999_000,
        )
        .unwrap();

        let q = db.list_quarantined_attachments().unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].threat_name.as_deref(), Some("Win.Test.EICAR_HDB-1"));

        let removed_blob = db.delete_quarantined_attachment("att-1").unwrap();
        assert_eq!(
            removed_blob.as_deref(),
            Some("00000000-0000-4000-8000-000000000099")
        );
        assert!(db.list_quarantined_attachments().unwrap().is_empty());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_drafts_settings_move_and_body_fts() {
        let dir = std::env::temp_dir().join(format!("tmail-p5-db-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("p5.db");
        let db_key = SecretKey::from_bytes([0x77; 32]);
        let db = MailDatabase::open_encrypted(&db_path, &db_key).unwrap();

        db.upsert_account(&AccountRecord {
            id: "acct-p5".to_owned(),
            label: "P5".to_owned(),
            email: "p5@example.invalid".to_owned(),
            provider_id: "generic".to_owned(),
            color_index: 0,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 1,
        })
        .unwrap();
        for (fid, kind) in [("inbox", FolderKind::Inbox), ("archive", FolderKind::Archive)] {
            db.upsert_folder(&FolderRecord {
                id: fid.to_owned(),
                account_id: "acct-p5".to_owned(),
                remote_name: fid.to_uppercase(),
                label: fid.to_owned(),
                kind,
                uid_validity: 1,
                uid_next: 2,
                highest_modseq: 1,
                unread_count: 0,
                total_count: 0,
            })
            .unwrap();
        }
        let mut msg = sample_msg("m-fts", "Subject Line", "short preview");
        msg.account_id = "acct-p5".to_owned();
        db.upsert_message(&msg, "short preview").unwrap();

        // Update Stage 1 body text in FTS5 and verify CJK search hits newly indexed body phrase.
        db.update_message_body_fts("m-fts", "季报合规审计结论已归档").unwrap();
        let found = db.search_messages(None, None, "审计结论", 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "m-fts");

        // Move folder + verify previous folder returned and counts updated, then undo.
        let prev = db.move_message_to_folder("m-fts", "archive").unwrap();
        assert_eq!(prev.as_deref(), Some("inbox"));
        assert_eq!(db.get_folder("archive").unwrap().unwrap().total_count, 1);
        assert_eq!(db.get_folder("inbox").unwrap().unwrap().total_count, 0);
        db.move_message_to_folder("m-fts", prev.as_deref().unwrap())
            .unwrap();

        // Tag toggle + unread toggle
        let tags1 = db.toggle_message_tag("m-fts", "Important").unwrap();
        assert_eq!(tags1, vec!["Important".to_owned()]);
        let tags2 = db.toggle_message_tag("m-fts", "Important").unwrap();
        assert!(tags2.is_empty());
        db.set_message_unread("m-fts", false).unwrap();
        assert!(!db.list_messages(None, None, 10).unwrap()[0].unread);

        // Encrypted draft CRUD & AppSettings persistence
        let draft = DraftRecord {
            id: "draft-1".to_owned(),
            account_id: "acct-p5".to_owned(),
            reply_to_message_id: Some("m-fts".to_owned()),
            in_reply_to: Some("<m-fts@example.invalid>".to_owned()),
            references_header: None,
            to_json: "[\"bob@partner.invalid\"]".to_owned(),
            cc_json: "[]".to_owned(),
            bcc_json: "[\"audit@corp.invalid\"]".to_owned(),
            subject: "Re: Subject Line".to_owned(),
            body_mode: ComposeBodyMode::Markdown,
            body_blob_uuid: Some("00000000-0000-4000-8000-000000000123".to_owned()),
            attachments_json: "[]".to_owned(),
            utc_date: true,
            strip_exif_default: true,
            updated_at_ms: 55_000,
        };
        db.upsert_draft(&draft).unwrap();
        assert_eq!(db.list_drafts(Some("acct-p5")).unwrap().len(), 1);
        let deleted_draft = db.delete_draft("draft-1").unwrap();
        assert_eq!(
            deleted_draft,
            Some((
                "acct-p5".to_owned(),
                "00000000-0000-4000-8000-000000000123".to_owned()
            ))
        );

        let prefs = AppSettingsRecord {
            radius_base: 15,
            shortcut_scheme: mail_core::domain::ShortcutScheme::Gmail,
            undo_send_delay_secs: 15,
            background_body_precache: true,
            ..Default::default()
        };
        db.save_app_settings(&prefs, 99).unwrap();
        let loaded = db.load_app_settings().unwrap();
        assert_eq!(loaded, prefs);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_concurrent_lookup_min_uid_and_worker_attachments() {
        let dir = std::env::temp_dir().join(format!("tmail-wal-db-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("wal.db");
        let db_key = SecretKey::from_bytes([0x88; 32]);
        let db1 = MailDatabase::open_encrypted(&db_path, &db_key).unwrap();
        let db2 = MailDatabase::open_encrypted(&db_path, &db_key).unwrap();

        db1.upsert_account(&AccountRecord {
            id: "acct-wal".to_owned(),
            label: "WAL".to_owned(),
            email: "wal@example.invalid".to_owned(),
            provider_id: "generic".to_owned(),
            color_index: 0,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 1,
        })
        .unwrap();
        db1.upsert_account_endpoint(&AccountEndpointRecord {
            account_id: "acct-wal".to_owned(),
            imap_host: "imap.example.invalid".to_owned(),
            imap_port: 993,
            imap_tls: TlsMode::ImplicitTls,
            smtp_host: "smtp.example.invalid".to_owned(),
            smtp_port: 465,
            smtp_tls: TlsMode::ImplicitTls,
            auth_mode: AuthMode::AppPassword,
            oauth_client_id: None,
            oauth_testing_mode: false,
            sent_folder_override: None,
        })
        .unwrap();
        db1.upsert_folder(&FolderRecord {
            id: "acct-wal:inbox".to_owned(),
            account_id: "acct-wal".to_owned(),
            remote_name: "INBOX".to_owned(),
            label: "Inbox".to_owned(),
            kind: FolderKind::Inbox,
            uid_validity: 1,
            uid_next: 100,
            highest_modseq: 1,
            unread_count: 0,
            total_count: 0,
        })
        .unwrap();

        let mut m1 = sample_msg("m-wal-1", "Older", "prev");
        m1.account_id = "acct-wal".to_owned();
        m1.folder_id = "acct-wal:inbox".to_owned();
        m1.uid = Some(42);
        let mut m2 = sample_msg("m-wal-2", "Newer", "prev");
        m2.account_id = "acct-wal".to_owned();
        m2.folder_id = "acct-wal:inbox".to_owned();
        m2.uid = Some(99);
        db1.upsert_message(&m1, "body1").unwrap();
        db2.upsert_message(&m2, "body2").unwrap();

        assert_eq!(db2.min_folder_uid("acct-wal:inbox").unwrap(), Some(42));
        assert_eq!(
            db2.get_message_by_id("m-wal-1").unwrap().unwrap().uid,
            Some(42)
        );
        assert_eq!(
            db2.list_configured_endpoint_account_ids().unwrap(),
            vec!["acct-wal".to_owned()]
        );

        let metas = vec![mail_core::ipc::AttachmentMeta {
            part_id: "att-0".to_owned(),
            filename: "report.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            size_bytes: 1024,
            has_bidi_override: false,
            scan_state: ScanState::Unscanned,
            scan_engine: None,
            scan_detail: None,
        }];
        assert_eq!(db2.upsert_worker_attachments("m-wal-1", &metas).unwrap(), 1);
        // Second call must be idempotent and not duplicate rows.
        assert_eq!(db1.upsert_worker_attachments("m-wal-1", &metas).unwrap(), 0);
        assert_eq!(db1.list_attachments("m-wal-1").unwrap().len(), 1);
        assert!(db1.get_message_by_id("m-wal-1").unwrap().unwrap().has_attachments);

        drop(db2);
        drop(db1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pgp_keys_seal_private_key_with_fingerprint_aad() {
        let dir = std::env::temp_dir().join(format!("tmail-pgp-db-{}", uuid::Uuid::new_v4()));
        let db = MailDatabase::open_encrypted(&dir.join("pgp.db"), &SecretKey::random().unwrap())
            .unwrap();
        let oauth_key = SecretKey::random().unwrap();

        db.upsert_account(&AccountRecord {
            id: "acct-pgp".to_owned(),
            label: "PGP".to_owned(),
            email: "alice@corp.invalid".to_owned(),
            provider_id: "generic".to_owned(),
            color_index: 0,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 1,
        })
        .unwrap();

        let rec = PgpKeyRecord {
            id: "pgp-1".to_owned(),
            account_id: "acct-pgp".to_owned(),
            email: "alice@corp.invalid".to_owned(),
            fingerprint_hex: "00112233445566778899AABBCCDDEEFF00112233".to_owned(),
            algorithm: "X25519+Ed25519".to_owned(),
            public_key_armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----...".to_owned(),
            has_private_key: true,
            created_at_ms: 99,
        };
        db.store_pgp_key(&oauth_key, &rec, Some(b"secret-key-json"))
            .unwrap();
        let list = db.list_pgp_keys().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].has_private_key);

        let opened = db
            .load_pgp_secret_bytes(&oauth_key, &rec.fingerprint_hex)
            .unwrap()
            .unwrap();
        assert_eq!(opened.as_slice(), b"secret-key-json");

        let wrong_key = SecretKey::random().unwrap();
        assert!(
            db.load_pgp_secret_bytes(&wrong_key, &rec.fingerprint_hex)
                .is_err()
        );
        assert!(db.delete_pgp_key("pgp-1").unwrap());
        assert!(db.list_pgp_keys().unwrap().is_empty());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smime_certs_and_spam_bayes_persistence_work_with_aad() {
        let dir = std::env::temp_dir().join(format!("tmail-smime-spam-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_key = SecretKey::random().unwrap();
        let oauth_key = SecretKey::random().unwrap();
        let mut db = MailDatabase::open_encrypted(&dir.join("mail.db"), &db_key).unwrap();

        db.upsert_account(&AccountRecord {
            id: "acct-smime".to_owned(),
            label: "Work".to_owned(),
            email: "alice@smime.invalid".to_owned(),
            provider_id: "imap".to_owned(),
            color_index: 0,
            sync_state: AccountSyncState::Synced,
            sent_policy_override: None,
            created_at_ms: 1,
        })
        .unwrap();

        let cert = SmimeCertRecord {
            id: "smime-1".to_owned(),
            account_id: "acct-smime".to_owned(),
            email: "alice@smime.invalid".to_owned(),
            subject_cn: "Alice".to_owned(),
            issuer_cn: "Alice".to_owned(),
            serial_hex: "01".to_owned(),
            fingerprint_sha256: "aabbccddeeff00112233445566778899".to_owned(),
            algorithm: "Ed25519 + X25519".to_owned(),
            cert_pem: "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n".to_owned(),
            has_private_key: true,
            not_before_ms: 1,
            not_after_ms: 1000,
            trusted: true,
            created_at_ms: 10,
        };
        db.store_smime_cert(&oauth_key, &cert, Some(b"smime-priv-bundle"))
            .unwrap();
        assert_eq!(db.list_smime_certs().unwrap().len(), 1);
        assert_eq!(
            db.load_smime_secret_bytes(&oauth_key, &cert.fingerprint_sha256)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"smime-priv-bundle"
        );
        let wrong_key = SecretKey::random().unwrap();
        assert!(
            db.load_smime_secret_bytes(&wrong_key, &cert.fingerprint_sha256)
                .is_err()
        );
        assert!(db.delete_smime_cert("smime-1").unwrap());

        let toks = vec!["free".to_owned(), "cash".to_owned()];
        let stats = db.record_spam_training_tokens(&toks, true).unwrap();
        assert_eq!(stats.total_spam_docs, 1);
        assert_eq!(stats.vocab_size, 2);
        let counts = db.lookup_spam_token_counts(&toks).unwrap();
        assert_eq!(counts.get("free"), Some(&(1, 0)));
        db.upsert_spam_rule(&SpamRuleRecord {
            id: "sr-1".to_owned(),
            kind: SpamRuleKind::BlockSender,
            pattern: "bad@spam.invalid".to_owned(),
            created_at_ms: 5,
        })
        .unwrap();
        assert_eq!(db.list_spam_rules().unwrap().len(), 1);
        assert!(db.delete_spam_rule("sr-1").unwrap());
        db.reset_spam_model().unwrap();
        assert_eq!(db.load_spam_model_stats().unwrap().vocab_size, 0);

        let jep = JmapEndpointRecord {
            account_id: "acct-smime".to_owned(),
            session_url: "https://jmap.example.invalid/.well-known/jmap".to_owned(),
            api_url: "https://jmap.example.invalid/jmap/api".to_owned(),
            download_url: "https://jmap.example.invalid/jmap/download/{accountId}/{blobId}/{name}".to_owned(),
            upload_url: "https://jmap.example.invalid/jmap/upload/{accountId}".to_owned(),
            primary_account_id: "u123".to_owned(),
            username: "alice@smime.invalid".to_owned(),
            updated_at_ms: 42,
        };
        db.upsert_jmap_endpoint(&jep).unwrap();
        assert_eq!(db.get_jmap_endpoint("acct-smime").unwrap().unwrap(), jep);
        assert_eq!(db.list_jmap_endpoints().unwrap().len(), 1);

        let cur = SyncCursorRecord {
            account_id: "acct-smime".to_owned(),
            protocol: AccountProtocol::Jmap,
            mailbox_state: Some("m1".to_owned()),
            email_state: Some("e1".to_owned()),
            last_sync_ms: 55,
            consecutive_failures: 0,
            backoff_until_ms: 0,
            last_error: None,
        };
        db.upsert_sync_cursor(&cur).unwrap();
        assert_eq!(db.get_sync_cursor("acct-smime").unwrap().unwrap(), cur);
        assert_eq!(db.list_sync_cursors().unwrap().len(), 1);

        assert!(db.update_account_profile("acct-smime", "Partner Mail", 5).unwrap());
        let accts_after_update = db.list_accounts().unwrap();
        let edited = accts_after_update
            .iter()
            .find(|a| a.id == "acct-smime")
            .unwrap();
        assert_eq!(edited.label, "Partner Mail");
        assert_eq!(edited.color_index, 5);

        // Custom folder creation, safe deletion migrating messages to archive, and Trash purge
        let custom_folder = db.create_custom_folder("acct-smime", "Receipts").unwrap();
        assert_eq!(custom_folder.kind, FolderKind::Custom);
        assert!(db.delete_custom_folder("inbox").is_err());
        let custom_msg = MessageRecord {
            id: "msg-custom-1".to_owned(),
            account_id: "acct-smime".to_owned(),
            folder_id: custom_folder.id.clone(),
            uid: Some(901),
            gm_msgid: None,
            gm_thrid: None,
            message_id: Some("<custom-1@smime.invalid>".to_owned()),
            in_reply_to: None,
            references_header: None,
            thread_id: "thr-custom-1".to_owned(),
            subject: "Quarterly Receipt".to_owned(),
            sender_name: "Billing".to_owned(),
            sender_address: "billing@smime.invalid".to_owned(),
            recipients_json: "[]".to_owned(),
            date_epoch_ms: 100,
            time_label: "09:00".to_owned(),
            date_group: "Today".to_owned(),
            preview: "Receipt attached".to_owned(),
            tags_json: "[]".to_owned(),
            spf_pass: true,
            dkim_pass: true,
            dmarc_pass: true,
            unread: true,
            starred: false,
            has_attachments: true,
            phishing_warning: false,
            scan_state: None,
            mime_plan_version: 1,
            mime_plan_json: None,
            raw_blob_uuid: Some("raw-custom-1".to_owned()),
            reparse_version: 1,
        };
        db.upsert_message(&custom_msg, "receipt token alpha").unwrap();
        db.upsert_attachments(&[AttachmentRecord {
            id: "msg-custom-1-att1".to_owned(),
            message_id: "msg-custom-1".to_owned(),
            part_id: "att1".to_owned(),
            filename: "receipt.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            size_bytes: 128,
            has_bidi_override: false,
            scan_state: ScanState::Unscanned,
            blob_uuid: Some("att-custom-1".to_owned()),
            sha256_hex: None,
            quarantined: false,
            scan_engine: None,
            scan_signature_version: None,
            scan_threat_name: None,
            scan_detail: None,
            scanned_at_ms: None,
        }])
        .unwrap();
        assert_eq!(db.delete_custom_folder(&custom_folder.id).unwrap(), 1);
        let archived = db
            .search_messages(Some("acct-smime"), Some("archive"), "receipt", 10)
            .unwrap();
        assert_eq!(archived.len(), 1);
        assert!(db.purge_folder_messages(Some("acct-smime"), "archive").is_err());
        db.upsert_folder(&FolderRecord {
            id: "trash".to_owned(),
            account_id: "acct-smime".to_owned(),
            remote_name: "Trash".to_owned(),
            label: "Trash".to_owned(),
            kind: FolderKind::Trash,
            uid_validity: 0,
            uid_next: 1,
            highest_modseq: 0,
            unread_count: 0,
            total_count: 0,
        })
        .unwrap();
        db.move_message_to_folder("msg-custom-1", "trash").unwrap();
        let trash_purged = db
            .purge_folder_messages(Some("acct-smime"), "trash")
            .unwrap();
        assert_eq!(trash_purged.purged_messages, 1);
        assert_eq!(
            trash_purged.raw_mail_uuids,
            vec![("acct-smime".to_owned(), "raw-custom-1".to_owned())]
        );
        assert_eq!(
            trash_purged.attachment_uuids,
            vec![("acct-smime".to_owned(), "att-custom-1".to_owned())]
        );
        assert!(
            db.search_messages(Some("acct-smime"), None, "receipt", 10)
                .unwrap()
                .is_empty()
        );

        let purged = db.delete_account_cascade("acct-smime").unwrap();
        assert!(purged.deleted_messages == 0);
        assert!(db.is_vault_initialized().unwrap());
        assert!(db.get_jmap_endpoint("acct-smime").unwrap().is_none());
        assert!(db.get_sync_cursor("acct-smime").unwrap().is_none());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_identities_and_mail_filter_rules_crud_and_cascade_work() {
        let dir = std::env::temp_dir().join(format!("tmail-ident-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = MailDatabase::open_encrypted(&dir.join("v.db"), &SecretKey::from_bytes([7u8; 32]))
            .unwrap();
        db.upsert_account(&AccountRecord {
            id: "acct-id-1".to_owned(),
            label: "Work".to_owned(),
            email: "alice@work.example".to_owned(),
            provider_id: "generic".to_owned(),
            color_index: 1,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 100,
        })
        .unwrap();

        let ident = AccountIdentityRecord {
            account_id: "acct-id-1".to_owned(),
            aliases_json: r#"["billing@work.example"]"#.to_owned(),
            signature_text: "Alice\nSecurity".to_owned(),
            signature_enabled: true,
            updated_at_ms: 200,
        };
        db.upsert_account_identity(&ident).unwrap();
        assert_eq!(db.get_account_identity("acct-id-1").unwrap(), Some(ident.clone()));
        assert_eq!(db.list_account_identities().unwrap().len(), 1);

        let rule = MailFilterRuleRecord {
            id: "flt-1".to_owned(),
            account_id: Some("acct-id-1".to_owned()),
            name: "Invoices".to_owned(),
            enabled: true,
            match_from: "billing@".to_owned(),
            match_subject: "invoice".to_owned(),
            require_attachment: false,
            action_kind: MailFilterActionKind::AddTag,
            action_value: "Finance".to_owned(),
            created_at_ms: 300,
        };
        db.insert_mail_filter_rule(&rule).unwrap();
        assert_eq!(db.list_mail_filter_rules().unwrap(), vec![rule]);
        assert!(db.set_mail_filter_rule_enabled("flt-1", false).unwrap());
        assert!(!db.list_mail_filter_rules().unwrap()[0].enabled);

        // Cascade delete clears both identity and account-scoped filter rule.
        db.delete_account_cascade("acct-id-1").unwrap();
        assert!(db.get_account_identity("acct-id-1").unwrap().is_none());
        assert!(db.list_mail_filter_rules().unwrap().is_empty());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pim_contacts_calendar_and_tasks_crud_and_reminders_work() {
        let dir = std::env::temp_dir().join(format!("tmail-pim-db-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = MailDatabase::open_encrypted(&dir.join("pim.db"), &SecretKey::from_bytes([9u8; 32]))
            .unwrap();

        let contact = ContactRecord {
            id: "c-1".to_owned(),
            display_name: "Alice".to_owned(),
            email: "alice@example.org".to_owned(),
            phone: "13800138000".to_owned(),
            organization: "Tmail".to_owned(),
            group_name: "Work".to_owned(),
            notes: "Security lead".to_owned(),
            local_avatar_path: None,
            starred: true,
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        db.upsert_contact(&contact).unwrap();
        assert_eq!(db.list_contacts("alice", true).unwrap().len(), 1);
        assert!(db.list_contact_emails().unwrap().contains("alice@example.org"));

        let ev = CalendarEventRecord {
            id: "ev-1".to_owned(),
            account_id: None,
            title: "Design Review".to_owned(),
            location: "Room A".to_owned(),
            description: "Review V2.7".to_owned(),
            start_epoch_ms: 1_000_000,
            end_epoch_ms: 4_600_000,
            all_day: false,
            color_index: 2,
            recurrence: RecurrenceKind::None,
            reminder_minutes: Some(10),
            reminder_fired_at_ms: None,
            source_message_id: None,
            ics_uid: Some("uid-design-review".to_owned()),
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        db.upsert_calendar_event(&ev).unwrap();
        assert_eq!(db.list_calendar_events(0, 5_000_000).unwrap().len(), 1);
        assert_eq!(db.list_due_calendar_reminders(900_000).unwrap().len(), 1);
        db.mark_calendar_reminder_fired("ev-1", 900_000).unwrap();
        assert!(db.list_due_calendar_reminders(900_000).unwrap().is_empty());

        let task = TaskRecord {
            id: "t-1".to_owned(),
            account_id: None,
            title: "Ship V2.7".to_owned(),
            notes: "Verify Windows build".to_owned(),
            status: TaskStatus::Todo,
            priority: TaskPriority::High,
            due_epoch_ms: Some(1_000_000),
            reminder_epoch_ms: Some(900_000),
            reminder_fired_at_ms: None,
            tags_json: "[]".to_owned(),
            source_message_id: None,
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        db.upsert_task(&task).unwrap();
        assert_eq!(db.list_tasks(TaskFilter::HighPriority, 500_000, 0).unwrap().len(), 1);
        assert_eq!(db.list_due_task_reminders(950_000).unwrap().len(), 1);
        db.mark_task_reminder_fired("t-1", 950_000).unwrap();
        assert!(db.list_due_task_reminders(950_000).unwrap().is_empty());
        assert_eq!(db.toggle_task_done("t-1", 1_000).unwrap(), Some(TaskStatus::Done));
        assert_eq!(db.list_tasks(TaskFilter::Completed, 500_000, 0).unwrap().len(), 1);

        assert!(db.delete_contact("c-1").unwrap());
        assert!(db.delete_calendar_event("ev-1").unwrap());
        assert!(db.delete_task("t-1").unwrap());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_sync_and_virtual_page_indexes_flags_and_concurrent_readonly() {
        let dir = std::env::temp_dir().join(format!("tmail-bulk-db-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("tmail.db");
        let key = SecretKey::random().unwrap();
        let db = MailDatabase::open_encrypted(&db_path, &key).unwrap();
        let ro = MailDatabase::open_encrypted_readonly(&db_path, &key).unwrap();

        db.upsert_account(&AccountRecord {
            id: "a1".to_owned(),
            label: "Test".to_owned(),
            email: "t@example.invalid".to_owned(),
            provider_id: "custom".to_owned(),
            color_index: 0,
            sent_policy_override: None,
            sync_state: AccountSyncState::Synced,
            created_at_ms: 100,
        })
        .unwrap();
        db.upsert_folder(&FolderRecord {
            id: "a1:inbox".to_owned(),
            account_id: "a1".to_owned(),
            remote_name: "INBOX".to_owned(),
            label: "Inbox".to_owned(),
            kind: FolderKind::Inbox,
            uid_validity: 1,
            uid_next: 500,
            highest_modseq: 0,
            unread_count: 0,
            total_count: 0,
        })
        .unwrap();

        let make_write = |uid: u32, unread: bool, starred: bool| SyncedMessageWrite {
            msg: MessageRecord {
                id: format!("a1:inbox-uid-{uid}"),
                account_id: "a1".to_owned(),
                folder_id: "a1:inbox".to_owned(),
                uid: Some(uid),
                gm_msgid: None,
                gm_thrid: None,
                message_id: Some(format!("<m-{uid}@example.invalid>")),
                in_reply_to: None,
                references_header: None,
                thread_id: format!("thr-{}", uid % 50),
                subject: format!("Subject {uid}"),
                sender_name: "Alice".to_owned(),
                sender_address: "alice@example.invalid".to_owned(),
                recipients_json: "[]".to_owned(),
                date_epoch_ms: 1_000_000 + i64::from(uid) * 1000,
                time_label: "Synced".to_owned(),
                date_group: "Mailbox".to_owned(),
                preview: format!("Preview {uid}"),
                tags_json: "[]".to_owned(),
                spf_pass: false,
                dkim_pass: false,
                dmarc_pass: false,
                unread,
                starred,
                has_attachments: false,
                phishing_warning: false,
                scan_state: None,
                mime_plan_version: 1,
                mime_plan_json: None,
                raw_blob_uuid: None,
                reparse_version: 1,
            },
            preview_body: format!("Preview {uid}"),
            attachments: Vec::new(),
        };

        // Batch ingest 200 messages (100 read, 100 unread) silently (0 notifications).
        let batch: Vec<SyncedMessageWrite> = (1..=200u32)
            .map(|u| make_write(u, u % 2 == 1, u % 10 == 0))
            .collect();
        let st = FolderSyncStateRecord {
            folder_id: "a1:inbox".to_owned(),
            account_id: "a1".to_owned(),
            uid_validity: 1,
            remote_exists: 200,
            synced_headers: 200,
            synced_bodies: 0,
            lowest_synced_uid: Some(1),
            last_seq_hint: Some(1),
            headers_complete: true,
            bodies_complete: false,
            status: BulkSyncRunStatus::Completed,
            last_error: None,
            updated_at_ms: 999,
        };
        let n = db
            .ingest_synced_metadata_batch("a1:inbox", &batch, Some(&st), false, 999)
            .unwrap();
        assert_eq!(n, 200);
        assert!(db.list_pending_notifications().unwrap().is_empty(), "historical ingest must emit 0 notifications");

        // Reconcile remote flags: UID 1 became read remotely, UID 3 has pending local action so stays protected!
        db.enqueue_pending_action(&PendingAction {
            id: "pa-protect-3".to_owned(),
            account_id: "a1".to_owned(),
            message_id: "a1:inbox-uid-3".to_owned(),
            kind: PendingActionKind::MarkUnread,
            payload_json: "{}".to_owned(),
            idempotency_key: "idem-pa-protect-3".to_owned(),
            attempts: 0,
            created_at_ms: 1000,
        })
        .unwrap();
        let rec = db
            .filter_missing_and_reconcile_flags(
                "a1:inbox",
                &[(1, true, true), (3, true, false), (201, false, false)],
            )
            .unwrap();
        assert_eq!(rec.missing_uids, vec![201]);
        assert_eq!(rec.flags_updated, 1);
        let m1 = db.get_message_by_id("a1:inbox-uid-1").unwrap().unwrap();
        assert!(!m1.unread && m1.starred, "UID 1 must mirror remote read+starred");
        let m3 = db.get_message_by_id("a1:inbox-uid-3").unwrap().unwrap();
        assert!(m3.unread, "UID 3 with pending local action must not be clobbered");

        // Read-only connection verifies exact count, deferred-join paging, and threaded mode.
        let spec = MessageListQuerySpec {
            account_id: Some("a1".to_owned()),
            folder_id: Some("a1:inbox".to_owned()),
            ..Default::default()
        };
        assert_eq!(ro.count_messages_filtered(&spec).unwrap(), 200);
        let p0 = ro.fetch_message_page(&spec, 0, 50).unwrap();
        assert_eq!(p0.len(), 50);
        assert_eq!(p0[0].uid, Some(200));
        let p_last = ro.fetch_message_page(&spec, 150, 50).unwrap();
        assert_eq!(p_last.last().unwrap().uid, Some(1));
        assert!(ro.fetch_message_page(&spec, 0, 50).is_ok());

        let mut thr_spec = spec.clone();
        thr_spec.group_by_thread = true;
        assert_eq!(ro.count_messages_filtered(&thr_spec).unwrap(), 50);
        let thr_page = ro.fetch_message_page(&thr_spec, 0, 20).unwrap();
        assert_eq!(thr_page.len(), 20);
        assert_eq!(thr_page[0].thread_count, 4);

        // Verify EXPLAIN QUERY PLAN uses index (no full SCAN messages).
        let plan: String = ro
            .conn
            .query_row(
                "EXPLAIN QUERY PLAN SELECT rowid FROM messages WHERE folder_id = 'a1:inbox' ORDER BY date_epoch_ms DESC, id DESC LIMIT 50 OFFSET 100",
                [],
                |r| r.get::<_, String>(3),
            )
            .unwrap();
        assert!(
            plan.contains("USING INDEX") || plan.contains("USING COVERING INDEX"),
            "expected indexed query plan, got: {plan}"
        );
        assert!(ro.get_folder_sync_state("a1:inbox").unwrap().unwrap().headers_complete);
        let ids = ro.list_message_ids_in_range(&spec, 0, 4).unwrap();
        assert_eq!(ids.len(), 5);
        assert_eq!(ids[0], "a1:inbox-uid-200");

        drop(ro);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unified_inbox_kway_union_and_sender_domains_cache_match_baseline() {
        let dir = std::env::temp_dir().join(format!("tmail-kway-domains-{}", uuid::Uuid::new_v4()));
        let db_path = dir.join("tmail.db");
        let db_key = SecretKey::from_bytes([0x66u8; 32]);
        let db = MailDatabase::open_encrypted(&db_path, &db_key).unwrap();
        let ro = MailDatabase::open_encrypted_readonly(&db_path, &db_key).unwrap();

        for (aid, fid) in [("a1", "a1:INBOX"), ("a2", "a2:INBOX")] {
            db.upsert_account(&AccountRecord {
                id: aid.to_owned(),
                email: format!("{aid}@example.invalid"),
                label: aid.to_owned(),
                provider_id: "custom".to_owned(),
                color_index: 0,
                sent_policy_override: None,
                sync_state: AccountSyncState::Synced,
                created_at_ms: 1,
            })
            .unwrap();
            db.upsert_folder(&FolderRecord {
                id: fid.to_owned(),
                account_id: aid.to_owned(),
                remote_name: "INBOX".to_owned(),
                label: "Inbox".to_owned(),
                kind: FolderKind::Inbox,
                uid_validity: 1,
                uid_next: 100,
                highest_modseq: 1,
                unread_count: 0,
                total_count: 0,
            })
            .unwrap();
        }
        for i in 0..40u32 {
            let (aid, fid, dom) = if i % 2 == 0 {
                ("a1", "a1:INBOX", format!("Alpha{}.Example", i % 5))
            } else {
                ("a2", "a2:INBOX", format!("Beta{}.Example", i % 4))
            };
            let ts = 1_700_000_000_000 + ((i / 2) as i64) * 1_000;
            let mut m = sample_msg(&format!("{aid}-m-{i:03}"), &format!("Subj {i}"), "Preview");
            m.account_id = aid.to_owned();
            m.folder_id = fid.to_owned();
            m.uid = Some(i + 1);
            m.sender_address = format!("user@{dom}");
            m.date_epoch_ms = ts;
            db.upsert_message(&m, "body").unwrap();
        }

        let spec = MessageListQuerySpec {
            account_id: None,
            folder_id: Some("inbox".to_owned()),
            ..Default::default()
        };
        assert_eq!(ro.count_messages_filtered(&spec).unwrap(), 40);
        let p0 = ro.fetch_message_page(&spec, 0, 15).unwrap();
        let p1 = ro.fetch_message_page(&spec, 15, 15).unwrap();
        let p2 = ro.fetch_message_page(&spec, 30, 15).unwrap();
        assert_eq!(p0.len() + p1.len() + p2.len(), 40);
        let paged_ids: Vec<String> = p0.into_iter().chain(p1).chain(p2).map(|m| m.id).collect();
        let search_ids: Vec<String> = ro
            .search_messages(None, Some("inbox"), "", 40)
            .unwrap()
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(paged_ids, search_ids, "K-way page union must match search_messages identically");
        assert_eq!(paged_ids[0], "a2-m-039");
        assert_eq!(paged_ids[1], "a1-m-038");

        assert_eq!(ro.list_known_contact_domains_cached("a1").unwrap().len(), 5);
        assert_eq!(ro.list_known_contact_domains("a2").unwrap().len(), 2);
        assert!(ro.list_known_contact_domains_cached("a1").unwrap().contains("alpha0.example"));

        db.conn
            .execute_batch(
                "DELETE FROM account_sender_domains;
                 DELETE FROM app_settings WHERE key = 'sender_domains_v1_ready';",
            )
            .unwrap();
        assert!(ro.list_known_contact_domains_cached("a1").unwrap().is_empty());
        let scanned = ro.scan_all_sender_domains().unwrap();
        assert_eq!(scanned.len(), 7);
        db.apply_backfilled_sender_domains(&scanned).unwrap();
        assert!(ro.has_app_flag("sender_domains_v1_ready").unwrap());
        assert_eq!(ro.list_known_contact_domains_cached("a1").unwrap().len(), 5);

        let _ = db.delete_account_cascade("a2").unwrap();
        assert!(ro.list_known_contact_domains_cached("a2").unwrap().is_empty());
        assert_eq!(ro.count_messages_filtered(&spec).unwrap(), 20);

        drop(ro);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
