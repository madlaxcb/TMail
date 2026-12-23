use mail_core::domain::{AccountRecord, FolderRecord, MessageRecord};
use mail_core::presentation::{AccountSyncState, FolderKind};
use mail_core::ScanState;
use mail_storage::crypto::SecretKey;
use mail_storage::db::MailDatabase;
use std::time::Instant;

fn main() {
    let dir = std::env::temp_dir().join(format!("tmail-perf20k-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("perf20k.db");
    let key = SecretKey::from_bytes([0x42; 32]);
    let db = MailDatabase::open_encrypted(&db_path, &key).expect("open encrypted db");

    db.upsert_account(&AccountRecord {
        id: "acct-perf".to_owned(),
        label: "Perf".to_owned(),
        email: "perf@corp.invalid".to_owned(),
        provider_id: "generic".to_owned(),
        color_index: 0,
        sent_policy_override: None,
        sync_state: AccountSyncState::Synced,
        created_at_ms: 1,
    })
    .expect("account");
    db.upsert_folder(&FolderRecord {
        id: "inbox".to_owned(),
        account_id: "acct-perf".to_owned(),
        remote_name: "INBOX".to_owned(),
        label: "Inbox".to_owned(),
        kind: FolderKind::Inbox,
        uid_validity: 1,
        uid_next: 20_001,
        highest_modseq: 1,
        unread_count: 1000,
        total_count: 20_000,
    })
    .expect("folder");

    let mut records = Vec::with_capacity(20_000);
    for i in 0..20_000u32 {
        let is_target = i == 12_345;
        let subject = if is_target {
            "2026年第四季度合规审计报告".to_owned()
        } else {
            format!("Weekly engineering digest #{i}")
        };
        let body = if is_target {
            "季报合规审计结论已归档，请核验 SHA256 与签名。".to_owned()
        } else {
            format!("Plain summary preview line for item {i}")
        };
        records.push((
            MessageRecord {
                id: format!("m-{i:05}"),
                account_id: "acct-perf".to_owned(),
                folder_id: "inbox".to_owned(),
                uid: Some(i + 1),
                gm_msgid: None,
                gm_thrid: None,
                message_id: Some(format!("<m-{i}@corp.invalid>")),
                in_reply_to: None,
                references_header: None,
                thread_id: format!("t-{}", i / 4),
                subject,
                sender_name: "Security Bot".to_owned(),
                sender_address: "bot@corp.invalid".to_owned(),
                recipients_json: "[\"perf@corp.invalid\"]".to_owned(),
                date_epoch_ms: 1_765_000_000_000 + i64::from(i) * 1000,
                time_label: "10:00".to_owned(),
                date_group: "Today".to_owned(),
                preview: body,
                tags_json: "[]".to_owned(),
                spf_pass: true,
                dkim_pass: true,
                dmarc_pass: true,
                unread: i % 5 == 0,
                starred: i % 50 == 0,
                has_attachments: false,
                phishing_warning: false,
                scan_state: Some(ScanState::EngineVerifiedNoDetection),
                mime_plan_version: 1,
                mime_plan_json: None,
                raw_blob_uuid: None,
                reparse_version: 1,
            },
            if is_target {
                "季报合规审计结论已归档，请核验 SHA256 与签名。"
            } else {
                "Plain summary preview line"
            },
        ));
    }

    let t_insert = Instant::now();
    db.upsert_messages_batch(&records).expect("batch 20k insert");
    let insert_ms = t_insert.elapsed().as_secs_f64() * 1000.0;

    let t_window = Instant::now();
    let newest = db
        .list_messages(Some("acct-perf"), Some("inbox"), 200)
        .expect("window list");
    let window_ms = t_window.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(newest.len(), 200);

    let t_fts = Instant::now();
    let hits = db
        .search_messages(Some("acct-perf"), None, "审计结论", 50)
        .expect("cjk fts5");
    let fts_ms = t_fts.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "m-12345");

    println!(
        "perf_20k: insert_20k_ms={insert_ms:.2} newest_200_window_ms={window_ms:.2} cjk_fts5_search_ms={fts_ms:.2}"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
