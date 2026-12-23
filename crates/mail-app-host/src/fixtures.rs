//! Phase 0 static fixtures: accounts, folder tree, mailbox list rows,
//! RFC5322 email payloads (zero external network), and gallery examples.

use mail_core::ScanState;
use mail_core::ipc::AttachmentMeta;
use mail_core::presentation::{AccountSyncState, FolderKind, FolderNode, MessageRow};

#[derive(Debug, Clone)]
pub struct AccountEntry {
    pub id: String,
    pub label: String,
    pub address: String,
    pub color_index: usize,
    pub sync_state: AccountSyncState,
}

#[derive(Debug, Clone)]
pub struct SeedMessage {
    pub row: MessageRow,
    pub folder_id: &'static str,
    pub tags: &'static [&'static str],
    pub spf_pass: bool,
    pub dkim_pass: bool,
    pub dmarc_pass: bool,
    pub attachments: Vec<AttachmentMeta>,
    pub raw_eml: Vec<u8>,
}

pub fn seed_accounts() -> Vec<AccountEntry> {
    vec![
        AccountEntry {
            id: "work".to_owned(),
            label: "Work Security".to_owned(),
            address: "sec-ops@corp.invalid".to_owned(),
            color_index: 0,
            sync_state: AccountSyncState::Synced,
        },
        AccountEntry {
            id: "personal".to_owned(),
            label: "Personal".to_owned(),
            address: "alice@mail.invalid".to_owned(),
            color_index: 2,
            sync_state: AccountSyncState::Syncing,
        },
    ]
}

pub fn seed_folders() -> Vec<FolderNode> {
    vec![
        FolderNode {
            id: "inbox".to_owned(),
            label: "Inbox".to_owned(),
            kind: FolderKind::Inbox,
            unread_count: 3,
            total_count: 5,
        },
        FolderNode {
            id: "starred".to_owned(),
            label: "Starred".to_owned(),
            kind: FolderKind::Starred,
            unread_count: 1,
            total_count: 2,
        },
        FolderNode {
            id: "sent".to_owned(),
            label: "Sent".to_owned(),
            kind: FolderKind::Sent,
            unread_count: 0,
            total_count: 1,
        },
        FolderNode {
            id: "archive".to_owned(),
            label: "Archive".to_owned(),
            kind: FolderKind::Archive,
            unread_count: 0,
            total_count: 1,
        },
        FolderNode {
            id: "spam".to_owned(),
            label: "Quarantine".to_owned(),
            kind: FolderKind::Spam,
            unread_count: 1,
            total_count: 1,
        },
        FolderNode {
            id: "trash".to_owned(),
            label: "Trash".to_owned(),
            kind: FolderKind::Trash,
            unread_count: 0,
            total_count: 0,
        },
    ]
}

pub fn seed_messages() -> Vec<SeedMessage> {
    vec![
        SeedMessage {
            row: MessageRow {
                id: "msg-security-audit".to_owned(),
                account_id: "work".to_owned(),
                sender_name: "Elena Rostova".to_owned(),
                sender_address: "elena@partner.invalid".to_owned(),
                subject: "Q4 Architecture Review & 中文排版兼容性测试".to_owned(),
                preview: "Attached summary specification and remote build digest (CJK mixed layout).".to_owned(),
                time_label: "09:42".to_owned(),
                date_group: "Today".to_owned(),
                unread: true,
                has_attachments: true,
                phishing_warning: false,
                scan_state: Some(ScanState::EngineVerifiedNoDetection),
            },
            folder_id: "inbox",
            tags: &["Architecture", "Phase 0"],
            spf_pass: true,
            dkim_pass: true,
            dmarc_pass: true,
            attachments: vec![
                AttachmentMeta {
                    part_id: "att-spec".to_owned(),
                    filename: "Tmail-Phase0-Spec.docx".to_owned(),
                    mime_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_owned(),
                    size_bytes: 284_160,
                    has_bidi_override: false,
                    scan_state: ScanState::EngineVerifiedNoDetection,
                    scan_engine: Some("Defender".to_owned()),
                    scan_detail: None,
                },
                AttachmentMeta {
                    part_id: "att-patch".to_owned(),
                    filename: "sandbox-notes.pdf".to_owned(),
                    mime_type: "application/pdf".to_owned(),
                    size_bytes: 96_256,
                    has_bidi_override: false,
                    scan_state: ScanState::OsProtectionPresent,
                    scan_engine: None,
                    scan_detail: None,
                },
            ],
            raw_eml: concat!(
                "From: Elena Rostova <elena@partner.invalid>\r\n",
                "Subject: Q4 Architecture Review & CJK Mixed\r\n",
                "Content-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n",
                "--b1\r\n",
                "Content-Type: text/plain; charset=UTF-8\r\n\r\n",
                "Hello team,\r\n\r\n",
                "Phase 0 two-stage isolation status:\r\n",
                "1. Stage 1 decodes headers and plain text before HTML layout.\r\n",
                "2. CJK mixed sample: 简体中文 / 繁體中文 / 日本語テスト / 한국어.\r\n",
                "3. Zero external network access during body rendering.\r\n",
                "--b1\r\n",
                "Content-Type: text/html; charset=UTF-8\r\n\r\n",
                "<html><body><h2>Phase 0 Isolation Digest</h2>",
                "<p>Mixed typography check: 简体中文 / 繁體中文 / 日本語 / 한국어.</p>",
                "<p>Remote tracking pixel test: <img src=\"https://tracker.invalid/pixel.png\" alt=\"blocked\"></p>",
                "<p>Reference link: <a href=\"https://docs.tmail.invalid/spec\">Read architecture spec</a></p>",
                "</body></html>\r\n",
                "--b1--\r\n"
            )
            .as_bytes()
            .to_vec(),
        },
        SeedMessage {
            row: MessageRow {
                id: "msg-phishing-bidi".to_owned(),
                account_id: "work".to_owned(),
                sender_name: "Urgent Billing Desk".to_owned(),
                sender_address: "notice@paypa1-alerts.invalid".to_owned(),
                subject: "Action Required: Verify wire transfer attachment".to_owned(),
                preview: "Link mismatch and Unicode RLO Bidi spoofing filename test sample.".to_owned(),
                time_label: "08:15".to_owned(),
                date_group: "Today".to_owned(),
                unread: true,
                has_attachments: true,
                phishing_warning: true,
                scan_state: Some(ScanState::Suspicious),
            },
            folder_id: "inbox",
            tags: &["Security Alert"],
            spf_pass: false,
            dkim_pass: false,
            dmarc_pass: false,
            attachments: vec![AttachmentMeta {
                part_id: "att-bidi".to_owned(),
                filename: "invoice_gp\u{202E}cod.exe".to_owned(),
                mime_type: "application/x-msdownload".to_owned(),
                size_bytes: 512_000,
                has_bidi_override: true,
                scan_state: ScanState::Suspicious,
                scan_engine: None,
                scan_detail: Some("Bidi RLO control character in filename".to_owned()),
            }],
            raw_eml: concat!(
                "From: Urgent Billing Desk <notice@paypa1-alerts.invalid>\r\n",
                "Subject: Action Required: Verify wire transfer attachment\r\n",
                "Content-Type: text/html; charset=UTF-8\r\n\r\n",
                "<html><body>",
                "<p>Please review the attached invoice immediately.</p>",
                "<p>Verify account: <a href=\"https://paypa1.example.invalid/login\">https://www.paypal.com/verify</a></p>",
                "<div style=\"position:fixed;top:0;left:0;z-index:99999\">Fake overlay attempt</div>",
                "</body></html>\r\n"
            )
            .as_bytes()
            .to_vec(),
        },
        SeedMessage {
            row: MessageRow {
                id: "msg-release-gate".to_owned(),
                account_id: "personal".to_owned(),
                sender_name: "Build Verification Bot".to_owned(),
                sender_address: "ci@builds.invalid".to_owned(),
                subject: "Weekly digest: table layout & oblique metrics".to_owned(),
                preview: "Multi-row digest email exercising CSS whitelist and 512px tile slicing.".to_owned(),
                time_label: "Yesterday".to_owned(),
                date_group: "Yesterday".to_owned(),
                unread: true,
                has_attachments: false,
                phishing_warning: false,
                scan_state: Some(ScanState::Unscanned),
            },
            folder_id: "inbox",
            tags: &["Digest"],
            spf_pass: true,
            dkim_pass: true,
            dmarc_pass: true,
            attachments: Vec::new(),
            raw_eml: concat!(
                "From: Build Bot <ci@builds.invalid>\r\n",
                "Subject: Weekly digest: table layout and oblique metrics\r\n",
                "Content-Type: text/html; charset=UTF-8\r\n\r\n",
                "<html><body><h3>Weekly Telemetry Summary</h3>",
                "<p><em>Italic rendering parity confirmed across CPU tiles.</em></p>",
                "<table border=\"1\" cellpadding=\"6\"><tr><th>Gate</th><th>Status</th></tr>",
                "<tr><td>No-Network Worker</td><td>Enforced / Fail-Closed</td></tr>",
                "<tr><td>Tile Slice Height</td><td>512 px BGRA8</td></tr></table>",
                "</body></html>\r\n"
            )
            .as_bytes()
            .to_vec(),
        },
        SeedMessage {
            row: MessageRow {
                id: "msg-quarantine-infected".to_owned(),
                account_id: "work".to_owned(),
                sender_name: "Unknown Gateway".to_owned(),
                sender_address: "bounce@untrusted.invalid".to_owned(),
                subject: "Quarantined payload example (AV engine match)".to_owned(),
                preview: "Demonstrates ScanState::Infected red danger pill and disabled preview.".to_owned(),
                time_label: "Mon".to_owned(),
                date_group: "Earlier".to_owned(),
                unread: false,
                has_attachments: true,
                phishing_warning: true,
                scan_state: Some(ScanState::Infected),
            },
            folder_id: "spam",
            tags: &["Quarantine"],
            spf_pass: false,
            dkim_pass: false,
            dmarc_pass: false,
            attachments: vec![AttachmentMeta {
                part_id: "att-bad".to_owned(),
                filename: "payload.zip".to_owned(),
                mime_type: "application/zip".to_owned(),
                size_bytes: 18_432,
                has_bidi_override: false,
                scan_state: ScanState::Infected,
                scan_engine: Some("Defender".to_owned()),
                scan_detail: Some("Threat: Trojan:Win32/EicarSample.A".to_owned()),
            }],
            raw_eml: b"From: Unknown <bounce@untrusted.invalid>\r\nSubject: Quarantined sample\r\nContent-Type: text/plain\r\n\r\nMessage held in quarantine pending admin inspection.\r\n".to_vec(),
        },
        SeedMessage {
            row: MessageRow {
                id: "msg-starred-roadmap".to_owned(),
                account_id: "personal".to_owned(),
                sender_name: "Kenji Takahashi".to_owned(),
                sender_address: "kenji@studio.invalid".to_owned(),
                subject: "UI Design Tokens & 5-Zone Spacing Audit".to_owned(),
                preview: "Confirmed 40px titlebar, 52px rail, 248px sidebar, 360px virtual list.".to_owned(),
                time_label: "Sun".to_owned(),
                date_group: "Earlier".to_owned(),
                unread: false,
                has_attachments: false,
                phishing_warning: false,
                scan_state: Some(ScanState::EngineVerifiedNoDetection),
            },
            folder_id: "starred",
            tags: &["Design"],
            spf_pass: true,
            dkim_pass: true,
            dmarc_pass: true,
            attachments: Vec::new(),
            raw_eml: b"From: Kenji <kenji@studio.invalid>\r\nSubject: UI Design Tokens\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSingle source of truth design/tokens.toml verified.\r\n".to_vec(),
        },
    ]
}
