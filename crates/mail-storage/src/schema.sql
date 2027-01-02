-- Tmail SQLCipher 4 + contentless FTS5 schema (Phase 1 baseline, Phase 2 compatible).

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY NOT NULL,
    label TEXT NOT NULL,
    email TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    color_index INTEGER NOT NULL DEFAULT 0,
    sent_policy_override TEXT,
    sync_state TEXT NOT NULL DEFAULT 'Synced',
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    remote_name TEXT NOT NULL,
    label TEXT NOT NULL,
    kind TEXT NOT NULL,
    uid_validity INTEGER NOT NULL DEFAULT 0,
    uid_next INTEGER NOT NULL DEFAULT 1,
    highest_modseq INTEGER NOT NULL DEFAULT 0,
    unread_count INTEGER NOT NULL DEFAULT 0,
    total_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_folders_account ON folders(account_id);

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    uid INTEGER,
    gm_msgid INTEGER,
    gm_thrid INTEGER,
    message_id TEXT,
    in_reply_to TEXT,
    references_header TEXT,
    thread_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    sender_address TEXT NOT NULL,
    recipients_json TEXT NOT NULL DEFAULT '[]',
    date_epoch_ms INTEGER NOT NULL,
    time_label TEXT NOT NULL,
    date_group TEXT NOT NULL,
    preview TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    spf_pass INTEGER NOT NULL DEFAULT 0,
    dkim_pass INTEGER NOT NULL DEFAULT 0,
    dmarc_pass INTEGER NOT NULL DEFAULT 0,
    unread INTEGER NOT NULL DEFAULT 1,
    starred INTEGER NOT NULL DEFAULT 0,
    has_attachments INTEGER NOT NULL DEFAULT 0,
    phishing_warning INTEGER NOT NULL DEFAULT 0,
    scan_state TEXT,
    mime_plan_version INTEGER NOT NULL DEFAULT 1,
    mime_plan_json TEXT,
    raw_blob_uuid TEXT,
    reparse_version INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_messages_account_folder_date
    ON messages(account_id, folder_id, date_epoch_ms DESC);
CREATE INDEX IF NOT EXISTS idx_messages_folder_uid
    ON messages(folder_id, uid);
CREATE INDEX IF NOT EXISTS idx_messages_folder_date
    ON messages(folder_id, date_epoch_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_date_global
    ON messages(date_epoch_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_folder_unread
    ON messages(folder_id, unread);
CREATE INDEX IF NOT EXISTS idx_messages_acct_gm_msgid
    ON messages(account_id, gm_msgid) WHERE gm_msgid IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_acct_gm_thrid
    ON messages(account_id, gm_thrid) WHERE gm_thrid IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_acct_msgid
    ON messages(account_id, message_id) WHERE message_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_acct_inreplyto
    ON messages(account_id, in_reply_to) WHERE in_reply_to IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_thread
    ON messages(thread_id);
CREATE INDEX IF NOT EXISTS idx_messages_reparse
    ON messages(reparse_version, date_epoch_ms DESC);

CREATE TABLE IF NOT EXISTS folder_sync_state (
    folder_id TEXT PRIMARY KEY NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    uid_validity INTEGER NOT NULL DEFAULT 0,
    remote_exists INTEGER NOT NULL DEFAULT 0,
    synced_headers INTEGER NOT NULL DEFAULT 0,
    synced_bodies INTEGER NOT NULL DEFAULT 0,
    lowest_synced_uid INTEGER,
    last_seq_hint INTEGER,
    headers_complete INTEGER NOT NULL DEFAULT 0,
    bodies_complete INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Idle',
    last_error TEXT,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_folder_sync_state_account
    ON folder_sync_state(account_id, status);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    subject_tokens,
    sender_tokens,
    body_tokens,
    content='',
    contentless_delete=1,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY NOT NULL,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    part_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    has_bidi_override INTEGER NOT NULL DEFAULT 0,
    scan_state TEXT NOT NULL,
    blob_uuid TEXT,
    sha256_hex TEXT,
    quarantined INTEGER NOT NULL DEFAULT 0,
    scan_engine TEXT,
    scan_signature_version TEXT,
    scan_threat_name TEXT,
    scan_detail TEXT,
    scanned_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id);

CREATE TABLE IF NOT EXISTS pending_actions (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_outbox (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    dispatched INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS outbound_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    category TEXT NOT NULL,
    target_host TEXT NOT NULL,
    reason TEXT NOT NULL,
    bytes_sent INTEGER NOT NULL DEFAULT 0,
    allowed INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_ledger_ts ON outbound_ledger(timestamp_ms DESC);

CREATE TABLE IF NOT EXISTS reparse_cursor (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    target_version INTEGER NOT NULL DEFAULT 1,
    last_message_rowid INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO reparse_cursor (id, target_version, last_message_rowid, updated_at_ms)
VALUES (1, 1, 0, 0);

CREATE TABLE IF NOT EXISTS account_endpoints (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    imap_host TEXT NOT NULL,
    imap_port INTEGER NOT NULL DEFAULT 993,
    imap_tls TEXT NOT NULL DEFAULT 'ImplicitTls',
    smtp_host TEXT NOT NULL,
    smtp_port INTEGER NOT NULL DEFAULT 465,
    smtp_tls TEXT NOT NULL DEFAULT 'ImplicitTls',
    auth_mode TEXT NOT NULL DEFAULT 'AppPassword',
    oauth_client_id TEXT,
    oauth_testing_mode INTEGER NOT NULL DEFAULT 0,
    sent_folder_override TEXT
);

-- Encrypted using HKDF DerivedKeyBundle::oauth_key (ChaCha20Poly1305 AEAD, AAD = account_id).
CREATE TABLE IF NOT EXISTS account_secrets (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

-- Global app secrets (e.g. outbound proxy password), AEAD-sealed under oauth_key.
CREATE TABLE IF NOT EXISTS app_secrets (
    key TEXT PRIMARY KEY NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_failures (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    folder_id TEXT NOT NULL,
    uid INTEGER,
    error_kind TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 1,
    next_retry_at_ms INTEGER NOT NULL,
    last_error TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_failures_retry
    ON sync_failures(account_id, next_retry_at_ms ASC);

CREATE TABLE IF NOT EXISTS outbound_queue (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL UNIQUE,
    from_address TEXT NOT NULL,
    recipients_json TEXT NOT NULL,
    subject TEXT NOT NULL,
    raw_blob_uuid TEXT NOT NULL,
    smtp_message_id TEXT NOT NULL,
    status TEXT NOT NULL,
    send_after_ms INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbound_due
    ON outbound_queue(status, send_after_ms ASC);

CREATE TABLE IF NOT EXISTS remote_content_whitelist (
    id TEXT PRIMARY KEY NOT NULL,
    sender_key TEXT NOT NULL,
    resource_origin TEXT NOT NULL,
    is_shared_cdn INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    UNIQUE(sender_key, resource_origin)
);

CREATE TABLE IF NOT EXISTS drafts (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    reply_to_message_id TEXT,
    in_reply_to TEXT,
    references_header TEXT,
    to_json TEXT NOT NULL DEFAULT '[]',
    cc_json TEXT NOT NULL DEFAULT '[]',
    bcc_json TEXT NOT NULL DEFAULT '[]',
    subject TEXT NOT NULL DEFAULT '',
    body_mode TEXT NOT NULL DEFAULT 'Markdown',
    body_blob_uuid TEXT,
    attachments_json TEXT NOT NULL DEFAULT '[]',
    utc_date INTEGER NOT NULL DEFAULT 1,
    strip_exif_default INTEGER NOT NULL DEFAULT 1,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drafts_updated ON drafts(updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY NOT NULL,
    value_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pgp_keys (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    fingerprint_hex TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    public_key_armor TEXT NOT NULL,
    secret_nonce BLOB,
    secret_ciphertext BLOB,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pgp_keys_email ON pgp_keys(email);

CREATE TABLE IF NOT EXISTS smime_certs (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    subject_cn TEXT NOT NULL,
    issuer_cn TEXT NOT NULL,
    serial_hex TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    cert_pem TEXT NOT NULL,
    secret_nonce BLOB,
    secret_ciphertext BLOB,
    not_before_ms INTEGER NOT NULL,
    not_after_ms INTEGER NOT NULL,
    trusted INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_smime_certs_email ON smime_certs(email);

CREATE TABLE IF NOT EXISTS spam_tokens (
    token TEXT PRIMARY KEY NOT NULL,
    spam_count INTEGER NOT NULL DEFAULT 0,
    ham_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS spam_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    total_spam_docs INTEGER NOT NULL DEFAULT 0,
    total_ham_docs INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS spam_rules (
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    pattern TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    UNIQUE(kind, pattern)
);

CREATE TABLE IF NOT EXISTS jmap_endpoints (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    session_url TEXT NOT NULL,
    api_url TEXT NOT NULL,
    download_url TEXT NOT NULL,
    upload_url TEXT NOT NULL DEFAULT '',
    primary_account_id TEXT NOT NULL,
    username TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_cursors (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    mailbox_state TEXT,
    email_state TEXT,
    last_sync_ms INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    backoff_until_ms INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS account_identities (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    aliases_json TEXT NOT NULL DEFAULT '[]',
    signature_text TEXT NOT NULL DEFAULT '',
    signature_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_filter_rules (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    match_from TEXT NOT NULL DEFAULT '',
    match_subject TEXT NOT NULL DEFAULT '',
    require_attachment INTEGER NOT NULL DEFAULT 0,
    action_kind TEXT NOT NULL,
    action_value TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL
);

-- V2.7-A Local encrypted PIM tables (zero network egress).
CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    organization TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    local_avatar_path TEXT,
    starred INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contacts_email ON contacts(email);
CREATE INDEX IF NOT EXISTS idx_contacts_name ON contacts(display_name);

CREATE TABLE IF NOT EXISTS calendar_events (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    start_epoch_ms INTEGER NOT NULL,
    end_epoch_ms INTEGER NOT NULL,
    all_day INTEGER NOT NULL DEFAULT 0,
    color_index INTEGER NOT NULL DEFAULT 0,
    recurrence TEXT NOT NULL DEFAULT 'None',
    reminder_minutes INTEGER,
    reminder_fired_at_ms INTEGER,
    source_message_id TEXT,
    ics_uid TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_calendar_range ON calendar_events(start_epoch_ms, end_epoch_ms);
CREATE INDEX IF NOT EXISTS idx_calendar_uid ON calendar_events(ics_uid);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Todo',
    priority TEXT NOT NULL DEFAULT 'Medium',
    due_epoch_ms INTEGER,
    reminder_epoch_ms INTEGER,
    reminder_fired_at_ms INTEGER,
    tags_json TEXT NOT NULL DEFAULT '[]',
    source_message_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_due ON tasks(status, due_epoch_ms);

-- V3.0.3 Lightweight WITHOUT ROWID cache of distinct sender domains per account.
CREATE TABLE IF NOT EXISTS account_sender_domains (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain     TEXT NOT NULL,
    PRIMARY KEY (account_id, domain)
) WITHOUT ROWID;
