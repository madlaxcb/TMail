//! End-to-end Phase 2 verification against local strict-TLS / STARTTLS mock IMAP4rev1
//! and SMTP Submission servers (2,000-msg windowed sync, UIDVALIDITY recovery,
//! Gmail X-GM-MSGID dedup, Sent APPEND crash recovery, undo cancel, STARTTLS refusal).

use crate::outbound_builder::OutboundBuildRequest;
use crate::send_worker::{process_due_outbound, queue_outbound_message};
use crate::sync_engine::{
    IdleWatchOutcome, backfill_older_window, fetch_message_raw_on_demand,
    manual_server_imap_search, sync_account_window, watch_inbox_idle_once,
};
use crate::tls::StrictTlsConnector;
use crate::AnonymousOutboundPolicy;
use mail_core::domain::{
    AccountEndpointRecord, AccountRecord, AuthMode, OutboundSendStatus, PendingAction,
    PendingActionKind, TlsMode,
};
use mail_core::presentation::AccountSyncState;
use mail_core::EgressCategory;
use mail_storage::blob_store::EncryptedBlobStore;
use mail_storage::credentials::StoredAccountSecret;
use mail_storage::crypto::SecretKey;
use mail_storage::db::MailDatabase;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn build_test_tls() -> (Arc<ServerConfig>, StrictTlsConnector) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("rcgen");
    let cert_der = cert.cert.der().clone();
    let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    #[allow(deprecated)]
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = ServerConfig::builder_with_provider(prov)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .unwrap();
    let connector = StrictTlsConnector::with_custom_root_store(Arc::new(roots)).unwrap();
    (Arc::new(srv_cfg), connector)
}

#[derive(Default)]
struct ImapMockState {
    uid_validity: AtomicU32,
    total_msgs: AtomicU32,
    is_gmail: AtomicBool,
    body_fetch_count: AtomicUsize,
    append_count: AtomicUsize,
    uid_store_count: AtomicUsize,
    search_count: AtomicUsize,
    push_idle_exists: AtomicBool,
}

fn spawn_mock_imap_server(
    srv_cfg: Arc<ServerConfig>,
    state: Arc<ImapMockState>,
    shutdown: Arc<AtomicBool>,
) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let cfg = Arc::clone(&srv_cfg);
                    let st = Arc::clone(&state);
                    std::thread::spawn(move || handle_imap_conn(sock, cfg, st));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, handle)
}

fn handle_imap_conn(sock: TcpStream, cfg: Arc<ServerConfig>, state: Arc<ImapMockState>) {
    let conn = ServerConnection::new(cfg).unwrap();
    let tls = StreamOwned::new(conn, sock);
    let mut reader = BufReader::new(tls);
    let _ = reader.get_mut().write_all(b"* OK Tmail Mock IMAP4rev1 ready\r\n");
    let _ = reader.get_mut().flush();

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.splitn(2, ' ');
        let tag = parts.next().unwrap_or("A0");
        let cmd = parts.next().unwrap_or("");
        let up = cmd.to_ascii_uppercase();

        if up == "CAPABILITY" {
            let gm = if state.is_gmail.load(Ordering::Relaxed) {
                " X-GM-EXT-1"
            } else {
                ""
            };
            let resp = format!("* CAPABILITY IMAP4rev1 MOVE IDLE{gm}\r\n{tag} OK CAPABILITY done\r\n");
            let _ = reader.get_mut().write_all(resp.as_bytes());
        } else if up.starts_with("LOGIN ") || up.starts_with("AUTHENTICATE ") {
            let _ = reader.get_mut().write_all(format!("{tag} OK Logged in\r\n").as_bytes());
        } else if up.starts_with("LIST ") {
            let resp = format!(
                "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n* LIST (\\Sent) \"/\" \"&XfJT0ZAB-\"\r\n{tag} OK LIST done\r\n"
            );
            let _ = reader.get_mut().write_all(resp.as_bytes());
        } else if up.starts_with("SELECT ") {
            let total = state.total_msgs.load(Ordering::Relaxed);
            let uv = state.uid_validity.load(Ordering::Relaxed);
            let resp = format!(
                "* {total} EXISTS\r\n* OK [UIDVALIDITY {uv}]\r\n* OK [UIDNEXT {}]\r\n* OK [HIGHESTMODSEQ 42]\r\n{tag} OK [READ-WRITE] SELECT ok\r\n",
                total + 1
            );
            let _ = reader.get_mut().write_all(resp.as_bytes());
        } else if up.starts_with("UID SEARCH ") {
            let total = state.total_msgs.load(Ordering::Relaxed);
            if up.contains("SUBJECT") || up.contains("BODY") {
                state.search_count.fetch_add(1, Ordering::Relaxed);
                let hit = total.min(1999);
                let _ = reader
                    .get_mut()
                    .write_all(format!("* SEARCH {hit}\r\n{tag} OK SEARCH done\r\n").as_bytes());
            } else {
                let uids: Vec<String> = (1..=total).map(|u| u.to_string()).collect();
                let _ = reader.get_mut().write_all(
                    format!("* SEARCH {}\r\n{tag} OK SEARCH done\r\n", uids.join(" ")).as_bytes(),
                );
            }
        } else if up.starts_with("UID FETCH ") && up.contains("BODY.PEEK[]") {
            state.body_fetch_count.fetch_add(1, Ordering::Relaxed);
            let uid_str = up
                .strip_prefix("UID FETCH ")
                .and_then(|r| r.split_whitespace().next())
                .unwrap_or("1");
            let eml = format!(
                "From: sender@example.invalid\r\nSubject: On-demand UID {uid_str}\r\n\r\nHello encrypted body {uid_str}\r\n"
            );
            let resp = format!(
                "* {uid_str} FETCH (UID {uid_str} BODY[] {{{}}}\r\n{eml})\r\n{tag} OK FETCH raw done\r\n",
                eml.len()
            );
            let _ = reader.get_mut().write_all(resp.as_bytes());
        } else if up.starts_with("UID FETCH ") {
            let uid_list_str = up
                .strip_prefix("UID FETCH ")
                .and_then(|r| r.split_whitespace().next())
                .unwrap_or("");
            let is_gmail = state.is_gmail.load(Ordering::Relaxed);
            let mut out = String::new();
            for uid_s in uid_list_str.split(',') {
                let Ok(uid) = uid_s.parse::<u32>() else {
                    continue;
                };
                // Dedup simulation on Gmail: UIDs 1999 and 2000 share same X-GM-MSGID if >1998
                let gm_msgid = if uid >= 1999 && is_gmail {
                    777_000
                } else {
                    100_000 + u64::from(uid)
                };
                let gm_part = if is_gmail {
                    format!(" X-GM-MSGID {gm_msgid} X-GM-THRID 888000")
                } else {
                    String::new()
                };
                let auth_hdr = if is_gmail {
                    "Authentication-Results: mx.google.com; spf=pass; dkim=pass header.d=example.invalid; dmarc=pass\r\nReferences: <root@example.invalid>\r\n\r\n"
                } else {
                    "Authentication-Results: mail.selfhosted.invalid; spf=pass; dkim=pass header.d=example.invalid; dmarc=pass\r\n\r\n"
                };
                out.push_str(&format!(
                    "* {uid} FETCH (UID {uid}{gm_part} FLAGS () INTERNALDATE \"16-Dec-2026 08:00:00 +0000\" ENVELOPE (\"Wed, 16 Dec 2026 08:00:00 +0000\" \"Msg #{uid}\" ((\"Bob\" NIL \"bob\" \"example.invalid\")) NIL NIL ((\"User\" NIL \"user\" \"example.invalid\")) NIL NIL \"<root@example.invalid>\" \"<m{uid}@example.invalid>\") BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 64 2) BODY[HEADER.FIELDS (REFERENCES AUTHENTICATION-RESULTS)] {{{}}}\r\n{auth_hdr})\r\n",
                    auth_hdr.len()
                ));
            }
            out.push_str(&format!("{tag} OK UID FETCH done\r\n"));
            let _ = reader.get_mut().write_all(out.as_bytes());
        } else if up.starts_with("UID STORE ") {
            state.uid_store_count.fetch_add(1, Ordering::Relaxed);
            let _ = reader.get_mut().write_all(format!("{tag} OK STORE done\r\n").as_bytes());
        } else if up.starts_with("APPEND ") {
            if let Some(open) = trimmed.rfind('{') {
                if let Some(close) = trimmed[open + 1..].find('}') {
                    let len: usize = trimmed[open + 1..open + 1 + close].parse().unwrap_or(0);
                    let _ = reader.get_mut().write_all(b"+ Ready for literal data\r\n");
                    let _ = reader.get_mut().flush();
                    let mut lit = vec![0u8; len + 2];
                    if reader.read_exact(&mut lit).is_ok() {
                        state.append_count.fetch_add(1, Ordering::Relaxed);
                        let _ = reader
                            .get_mut()
                            .write_all(format!("{tag} OK APPEND completed\r\n").as_bytes());
                    }
                }
            }
        } else if up == "IDLE" {
            let _ = reader.get_mut().write_all(b"+ idling\r\n");
            let _ = reader.get_mut().flush();
            if state.push_idle_exists.load(Ordering::Relaxed) {
                let _ = reader.get_mut().write_all(b"* 42 EXISTS\r\n");
                let _ = reader.get_mut().flush();
            }
            loop {
                let mut done_line = String::new();
                match reader.read_line(&mut done_line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if done_line.trim().eq_ignore_ascii_case("DONE") {
                            let _ = reader
                                .get_mut()
                                .write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes());
                            break;
                        }
                    }
                }
            }
        } else if up == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE closing\r\n{tag} OK LOGOUT\r\n").as_bytes());
            let _ = reader.get_mut().flush();
            break;
        } else {
            let _ = reader.get_mut().write_all(format!("{tag} OK\r\n").as_bytes());
        }
        let _ = reader.get_mut().flush();
    }
}

#[derive(Default)]
struct SmtpMockState {
    advertise_starttls: AtomicBool,
    mail_from_count: AtomicUsize,
    auth_count: AtomicUsize,
}

fn spawn_mock_smtp_server(
    srv_cfg: Arc<ServerConfig>,
    starttls_only: bool,
    state: Arc<SmtpMockState>,
    shutdown: Arc<AtomicBool>,
) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let cfg = Arc::clone(&srv_cfg);
                    let st = Arc::clone(&state);
                    std::thread::spawn(move || handle_smtp_conn(sock, cfg, starttls_only, st));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, handle)
}

fn handle_smtp_conn(
    sock: TcpStream,
    cfg: Arc<ServerConfig>,
    starttls_only: bool,
    state: Arc<SmtpMockState>,
) {
    enum SmtpStream {
        Plain(BufReader<TcpStream>),
        Tls(Box<BufReader<StreamOwned<ServerConnection, TcpStream>>>),
    }

    let mut io = if starttls_only {
        let mut r = BufReader::new(sock);
        let _ = r.get_mut().write_all(b"220 mock.smtp ESMTP ready\r\n");
        let _ = r.get_mut().flush();
        SmtpStream::Plain(r)
    } else {
        let conn = ServerConnection::new(cfg.clone()).unwrap();
        let mut r = BufReader::new(StreamOwned::new(conn, sock));
        let _ = r.get_mut().write_all(b"220 mock.smtp ESMTP ready\r\n");
        let _ = r.get_mut().flush();
        SmtpStream::Tls(Box::new(r))
    };

    loop {
        let mut line = String::new();
        let n = match &mut io {
            SmtpStream::Plain(r) => r.read_line(&mut line),
            SmtpStream::Tls(r) => r.read_line(&mut line),
        };
        if !matches!(n, Ok(len) if len > 0) {
            break;
        }
        let up = line.trim().to_ascii_uppercase();
        if up.starts_with("EHLO ") {
            let reply = if matches!(io, SmtpStream::Plain(_))
                && state.advertise_starttls.load(Ordering::Relaxed)
            {
                "250-mock.smtp\r\n250-STARTTLS\r\n250 AUTH PLAIN XOAUTH2\r\n"
            } else {
                "250-mock.smtp\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 AUTH PLAIN XOAUTH2\r\n"
            };
            match &mut io {
                SmtpStream::Plain(r) => {
                    let _ = r.get_mut().write_all(reply.as_bytes());
                    let _ = r.get_mut().flush();
                }
                SmtpStream::Tls(r) => {
                    let _ = r.get_mut().write_all(reply.as_bytes());
                    let _ = r.get_mut().flush();
                }
            }
        } else if up == "STARTTLS" {
            let SmtpStream::Plain(mut r) = io else {
                break;
            };
            let _ = r.get_mut().write_all(b"220 Ready to start TLS\r\n");
            let _ = r.get_mut().flush();
            let raw_sock = r.into_inner();
            let conn = ServerConnection::new(cfg.clone()).unwrap();
            io = SmtpStream::Tls(Box::new(BufReader::new(StreamOwned::new(conn, raw_sock))));
        } else if up.starts_with("AUTH ") {
            state.auth_count.fetch_add(1, Ordering::Relaxed);
            if let SmtpStream::Tls(r) = &mut io {
                let _ = r.get_mut().write_all(b"235 Authentication succeeded\r\n");
                let _ = r.get_mut().flush();
            }
        } else if up.starts_with("MAIL FROM:") {
            state.mail_from_count.fetch_add(1, Ordering::Relaxed);
            if let SmtpStream::Tls(r) = &mut io {
                let _ = r.get_mut().write_all(b"250 OK\r\n");
                let _ = r.get_mut().flush();
            }
        } else if up.starts_with("RCPT TO:") {
            if let SmtpStream::Tls(r) = &mut io {
                let _ = r.get_mut().write_all(b"250 OK\r\n");
                let _ = r.get_mut().flush();
            }
        } else if up == "DATA" {
            if let SmtpStream::Tls(r) = &mut io {
                let _ = r.get_mut().write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n");
                let _ = r.get_mut().flush();
                loop {
                    let mut body_line = String::new();
                    if r.read_line(&mut body_line).unwrap_or(0) == 0 || body_line == ".\r\n" {
                        break;
                    }
                }
                let _ = r.get_mut().write_all(b"250 Queued\r\n");
                let _ = r.get_mut().flush();
            }
        } else if up == "QUIT" {
            match &mut io {
                SmtpStream::Plain(r) => {
                    let _ = r.get_mut().write_all(b"221 Bye\r\n");
                    let _ = r.get_mut().flush();
                }
                SmtpStream::Tls(r) => {
                    let _ = r.get_mut().write_all(b"221 Bye\r\n");
                    let _ = r.get_mut().flush();
                }
            }
            break;
        }
    }
}

#[test]
fn end_to_end_2000_msg_windowed_sync_uidvalidity_dedup_and_ondemand_raw() {
    let (srv_cfg, connector) = build_test_tls();
    let imap_state = Arc::new(ImapMockState::default());
    imap_state.uid_validity.store(100, Ordering::Relaxed);
    imap_state.total_msgs.store(2000, Ordering::Relaxed);
    imap_state.is_gmail.store(true, Ordering::Relaxed);
    let shutdown = Arc::new(AtomicBool::new(false));
    let (imap_port, imap_handle) =
        spawn_mock_imap_server(srv_cfg, Arc::clone(&imap_state), Arc::clone(&shutdown));

    let dir = std::env::temp_dir().join(format!("tmail-p2-sync-{}", uuid::Uuid::new_v4()));
    let db_key = SecretKey::random().unwrap();
    let blob_key = SecretKey::random().unwrap();
    let oauth_key = SecretKey::random().unwrap();
    let db = MailDatabase::open_encrypted(&dir.join("tmail.db"), &db_key).unwrap();
    let blobs = EncryptedBlobStore::new(&dir.join("blobs"), blob_key).unwrap();

    db.upsert_account(&AccountRecord {
        id: "acct-gm".to_owned(),
        label: "Gmail Test".to_owned(),
        email: "user@example.invalid".to_owned(),
        provider_id: "gmail".to_owned(),
        color_index: 0,
        sent_policy_override: None,
        sync_state: AccountSyncState::Synced,
        created_at_ms: 1,
    })
    .unwrap();
    db.upsert_account_endpoint(&AccountEndpointRecord {
        account_id: "acct-gm".to_owned(),
        imap_host: "localhost".to_owned(),
        imap_port,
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
        "acct-gm",
        &StoredAccountSecret::AppPassword {
            username: "user@example.invalid".to_owned(),
            password: "pw".to_owned(),
        },
        100,
    )
    .unwrap();

    let timeout = Duration::from_secs(5);
    // 1. Initial windowed reverse sync pulls latest 200 (1801..=2000) with ZERO raw body downloads.
    let rep = sync_account_window(&db, &connector, &oauth_key, "acct-gm", 200, timeout, 1_000)
        .expect("window sync");
    assert_eq!(rep.folders_synced, 2); // INBOX + "&XfJT0ZAB-" ("已发送")
    assert_eq!(imap_state.body_fetch_count.load(Ordering::Relaxed), 0);
    assert!(rep.backfill_remaining > 0);
    // Verify Gmail X-GM-MSGID deduplication occurred for UID 1999 & 2000
    assert!(rep.deduplicated_gm_msgid >= 1);

    let inbox_msgs = db
        .list_messages(Some("acct-gm"), Some("acct-gm:inbox"), 500)
        .unwrap();
    assert_eq!(inbox_msgs.len(), 200);
    assert!(inbox_msgs.iter().all(|m| m.raw_blob_uuid.is_none()));
    // Whitelisted Gmail Auth-Results passed!
    assert!(inbox_msgs[0].dkim_pass && inbox_msgs[0].dmarc_pass);

    // 2. Backfill older historical window (< 1801) fetches 50 older headers.
    let backfilled = backfill_older_window(
        &db,
        &connector,
        &oauth_key,
        "acct-gm",
        "acct-gm:inbox",
        50,
        timeout,
        2_000,
    )
    .unwrap();
    assert_eq!(backfilled, 50);

    // 3. Open one message -> fetches BODY.PEEK[] on demand and seals into AEAD BlobStore.
    let target_id = inbox_msgs[0].id.clone();
    let blob_uuid = fetch_message_raw_on_demand(
        &db,
        &blobs,
        &connector,
        &oauth_key,
        "acct-gm",
        &target_id,
        timeout,
        3_000,
    )
    .unwrap();
    assert_eq!(imap_state.body_fetch_count.load(Ordering::Relaxed), 1);
    let decrypted = blobs
        .get_blob(
            "acct-gm",
            mail_storage::blob_store::BlobKind::RawMessage,
            &blob_uuid,
            None,
        )
        .unwrap();
    assert!(String::from_utf8_lossy(&decrypted).contains("Hello encrypted body"));

    // 4. UIDVALIDITY change + pending_action replay preserves queued action and resets cleanly.
    db.enqueue_pending_action(&PendingAction {
        id: "pa-1".to_owned(),
        account_id: "acct-gm".to_owned(),
        message_id: target_id.clone(),
        kind: PendingActionKind::MarkRead,
        payload_json: "{}".to_owned(),
        idempotency_key: "idem-pa-1".to_owned(),
        attempts: 0,
        created_at_ms: 4_000,
    })
    .unwrap();
    imap_state.uid_validity.store(202, Ordering::Relaxed);
    let rep2 = sync_account_window(&db, &connector, &oauth_key, "acct-gm", 50, timeout, 5_000)
        .expect("resync after uidvalidity change");
    assert!(rep2.uidvalidity_resets >= 1);
    assert_eq!(rep2.pending_replayed, 1);
    assert!(imap_state.uid_store_count.load(Ordering::Relaxed) >= 1);

    // 5. Explicit server IMAP SEARCH logs MailTransport ledger entry.
    let hits = manual_server_imap_search(
        &db,
        &connector,
        &oauth_key,
        "acct-gm",
        "acct-gm:inbox",
        "budget",
        timeout,
        6_000,
    )
    .unwrap();
    assert_eq!(hits, vec![1999]);
    let ledger = db.recent_ledger_entries(20).unwrap();
    assert!(ledger.iter().any(|e| e.category == EgressCategory::MailTransport));

    shutdown.store(true, Ordering::Relaxed);
    let _ = imap_handle.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn end_to_end_sent_policy_crash_recovery_undo_and_starttls_refusal() {
    let (srv_cfg, connector) = build_test_tls();
    let imap_state = Arc::new(ImapMockState::default());
    imap_state.uid_validity.store(50, Ordering::Relaxed);
    imap_state.total_msgs.store(1, Ordering::Relaxed);
    imap_state.is_gmail.store(false, Ordering::Relaxed);

    let smtp_state = Arc::new(SmtpMockState::default());
    smtp_state.advertise_starttls.store(true, Ordering::Relaxed);
    let shutdown = Arc::new(AtomicBool::new(false));
    let (imap_port, imap_h) = spawn_mock_imap_server(
        Arc::clone(&srv_cfg),
        Arc::clone(&imap_state),
        Arc::clone(&shutdown),
    );
    let (smtp_port, smtp_h) = spawn_mock_smtp_server(
        Arc::clone(&srv_cfg),
        true,
        Arc::clone(&smtp_state),
        Arc::clone(&shutdown),
    );

    let dir = std::env::temp_dir().join(format!("tmail-p2-send-{}", uuid::Uuid::new_v4()));
    let db_key = SecretKey::random().unwrap();
    let blob_key = SecretKey::random().unwrap();
    let oauth_key = SecretKey::random().unwrap();
    let db = MailDatabase::open_encrypted(&dir.join("tmail.db"), &db_key).unwrap();
    let blobs = EncryptedBlobStore::new(&dir.join("blobs"), blob_key).unwrap();

    // Seed custom IMAP/SMTP account (Sent policy = AppendToSent)
    db.upsert_account(&AccountRecord {
        id: "acct-qq".to_owned(),
        label: "QQ Custom".to_owned(),
        email: "u@qq.invalid".to_owned(),
        provider_id: "qq".to_owned(),
        color_index: 1,
        sent_policy_override: None,
        sync_state: AccountSyncState::Synced,
        created_at_ms: 1,
    })
    .unwrap();
    db.upsert_account_endpoint(&AccountEndpointRecord {
        account_id: "acct-qq".to_owned(),
        imap_host: "localhost".to_owned(),
        imap_port,
        imap_tls: TlsMode::ImplicitTls,
        smtp_host: "localhost".to_owned(),
        smtp_port,
        smtp_tls: TlsMode::StartTls,
        auth_mode: AuthMode::AppPassword,
        oauth_client_id: None,
        oauth_testing_mode: false,
        sent_folder_override: Some("Sent".to_owned()),
    })
    .unwrap();
    db.store_account_secret(
        &oauth_key,
        "acct-qq",
        &StoredAccountSecret::AppPassword {
            username: "u@qq.invalid".to_owned(),
            password: "pw".to_owned(),
        },
        10,
    )
    .unwrap();

    let to = vec!["dest@partner.invalid".to_owned()];
    let req = OutboundBuildRequest {
        from_email: "u@qq.invalid",
        to_emails: &to,
        cc_emails: &[],
        bcc_emails: &[],
        subject: "Test Send",
        body_plain: "Body",
        body_html: None,
        in_reply_to: None,
        references: None,
        now_epoch_secs: 1_765_872_000,
        policy: AnonymousOutboundPolicy::default(),
        attachments: &[],
    };

    // 1. Undo within 5s window cancels cleanly before SMTP ever connects.
    let undo_item = queue_outbound_message(&db, &blobs, &req, "acct-qq", "idem-undo", 5, 1_000).unwrap();
    assert_eq!(undo_item.status, OutboundSendStatus::DelayedUndo);
    assert!(db.cancel_outbound_if_delayed(&undo_item.id).unwrap());

    // 2. Normal item waits 5s then dispatches SMTP + IMAP APPEND.
    let _send_item = queue_outbound_message(&db, &blobs, &req, "acct-qq", "idem-real", 5, 1_000).unwrap();
    let timeout = Duration::from_secs(5);
    // Before 5s elapsed: nothing sent!
    let early = process_due_outbound(&db, &blobs, &connector, &oauth_key, 3_000, timeout).unwrap();
    assert_eq!(early.smtp_sent, 0);
    // After 5s elapsed: SMTP sent + APPEND Sent completed!
    let sent = process_due_outbound(&db, &blobs, &connector, &oauth_key, 7_000, timeout).unwrap();
    assert_eq!(sent.smtp_sent, 1);
    assert_eq!(sent.imap_appended, 1);
    assert_eq!(smtp_state.mail_from_count.load(Ordering::Relaxed), 1);
    assert_eq!(imap_state.append_count.load(Ordering::Relaxed), 1);

    // 3. Crash recovery simulation: item stuck in SentNeedsAppend executes IMAP APPEND ONLY (no duplicate SMTP).
    let crash_item = queue_outbound_message(&db, &blobs, &req, "acct-qq", "idem-crash", 0, 8_000).unwrap();
    db.transition_outbound_status(&crash_item.id, OutboundSendStatus::SentNeedsAppend, 1, None)
        .unwrap();
    let recovered = process_due_outbound(&db, &blobs, &connector, &oauth_key, 9_000, timeout).unwrap();
    assert_eq!(recovered.smtp_sent, 0);
    assert_eq!(recovered.imap_appended, 1);
    assert_eq!(smtp_state.mail_from_count.load(Ordering::Relaxed), 1);
    assert_eq!(imap_state.append_count.load(Ordering::Relaxed), 2);

    // 4. STARTTLS refusal: server drops STARTTLS advertisement -> client refuses to transmit AUTH!
    smtp_state.advertise_starttls.store(false, Ordering::Relaxed);
    let _no_tls = queue_outbound_message(&db, &blobs, &req, "acct-qq", "idem-notls", 0, 10_000).unwrap();
    let err_rep = process_due_outbound(&db, &blobs, &connector, &oauth_key, 11_000, timeout).unwrap();
    assert_eq!(err_rep.failed, 1);
    assert_eq!(err_rep.smtp_sent, 0);
    // Auth attempt count remained 1 (only from item #2), zero plaintext auth sent!
    assert_eq!(smtp_state.auth_count.load(Ordering::Relaxed), 1);

    shutdown.store(true, Ordering::Relaxed);
    let _ = imap_h.join();
    let _ = smtp_h.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn imap_idle_detects_new_mail_and_handles_timeout() {
    let (srv_cfg, connector) = build_test_tls();
    let imap_state = Arc::new(ImapMockState::default());
    imap_state.uid_validity.store(77, Ordering::Relaxed);
    imap_state.total_msgs.store(3, Ordering::Relaxed);
    imap_state.push_idle_exists.store(true, Ordering::Relaxed);

    let shutdown = Arc::new(AtomicBool::new(false));
    let (imap_port, imap_h) = spawn_mock_imap_server(
        Arc::clone(&srv_cfg),
        Arc::clone(&imap_state),
        Arc::clone(&shutdown),
    );

    let dir = std::env::temp_dir().join(format!("tmail-idle-test-{}", uuid::Uuid::new_v4()));
    let db_key = SecretKey::random().unwrap();
    let oauth_key = SecretKey::random().unwrap();
    let db = MailDatabase::open_encrypted(&dir.join("tmail.db"), &db_key).unwrap();

    db.upsert_account(&AccountRecord {
        id: "acct-idle".to_owned(),
        label: "IDLE".to_owned(),
        email: "idle@example.invalid".to_owned(),
        provider_id: "generic".to_owned(),
        color_index: 0,
        sent_policy_override: None,
        sync_state: AccountSyncState::Synced,
        created_at_ms: 1,
    })
    .unwrap();
    db.upsert_account_endpoint(&AccountEndpointRecord {
        account_id: "acct-idle".to_owned(),
        imap_host: "localhost".to_owned(),
        imap_port,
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
        "acct-idle",
        &StoredAccountSecret::AppPassword {
            username: "idle@example.invalid".to_owned(),
            password: "pw".to_owned(),
        },
        1,
    )
    .unwrap();

    let hit = watch_inbox_idle_once(
        &db,
        &connector,
        &oauth_key,
        "acct-idle",
        Duration::from_millis(400),
        Duration::from_secs(3),
        10_000,
    )
    .unwrap();
    assert_eq!(hit, IdleWatchOutcome::NewMailDetected);

    imap_state.push_idle_exists.store(false, Ordering::Relaxed);
    let timed_out = watch_inbox_idle_once(
        &db,
        &connector,
        &oauth_key,
        "acct-idle",
        Duration::from_millis(120),
        Duration::from_secs(3),
        11_000,
    )
    .unwrap();
    assert_eq!(timed_out, IdleWatchOutcome::TimedOut);

    let ledger = db.recent_ledger_entries(10).unwrap();
    assert_eq!(ledger.len(), 2);
    assert!(ledger.iter().all(|e| e.category == EgressCategory::MailTransport));

    shutdown.store(true, Ordering::Relaxed);
    let _ = imap_h.join();
    let _ = std::fs::remove_dir_all(&dir);
}
