//! Domain entities for encrypted storage, threading, and offline sync queues.

use crate::presentation::{AccountSyncState, FolderKind};
use crate::ScanState;
use serde::{Deserialize, Serialize};

/// Persisted email account record (`accounts` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub label: String,
    pub email: String,
    pub provider_id: String,
    pub color_index: u16,
    pub sent_policy_override: Option<String>,
    pub sync_state: AccountSyncState,
    pub created_at_ms: i64,
}

/// Persisted mailbox folder record (`folders` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRecord {
    pub id: String,
    pub account_id: String,
    pub remote_name: String,
    pub label: String,
    pub kind: FolderKind,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub highest_modseq: u64,
    pub unread_count: u32,
    pub total_count: u32,
}

/// Versioned MIME structure summary persisted in `mime_plan_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MimePartSummary {
    pub part_id: String,
    pub content_type: String,
    pub filename: Option<String>,
    pub size_bytes: u64,
    pub is_attachment: bool,
}

/// Versioned MIME plan cached after IMAP `BODYSTRUCTURE` or Worker Stage 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MimePlanV1 {
    pub version: u32,
    pub has_html: bool,
    pub has_plain: bool,
    pub parts: Vec<MimePartSummary>,
}

/// Persisted email message metadata record (`messages` table).
/// Includes Phase 2 threading (`message_id`, `in_reply_to`, `references`, `thread_id`)
/// and progressive reparse versioning (`mime_plan_version`, `reparse_version`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: String,
    pub account_id: String,
    pub folder_id: String,
    pub uid: Option<u32>,
    pub gm_msgid: Option<u64>,
    pub gm_thrid: Option<u64>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references_header: Option<String>,
    pub thread_id: String,
    pub subject: String,
    pub sender_name: String,
    pub sender_address: String,
    pub recipients_json: String,
    pub date_epoch_ms: i64,
    pub time_label: String,
    pub date_group: String,
    pub preview: String,
    pub tags_json: String,
    pub spf_pass: bool,
    pub dkim_pass: bool,
    pub dmarc_pass: bool,
    pub unread: bool,
    pub starred: bool,
    pub has_attachments: bool,
    pub phishing_warning: bool,
    pub scan_state: Option<ScanState>,
    pub mime_plan_version: u32,
    pub mime_plan_json: Option<String>,
    pub raw_blob_uuid: Option<String>,
    pub reparse_version: u32,
}

/// Persisted attachment record (`attachments` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRecord {
    pub id: String,
    pub message_id: String,
    pub part_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub has_bidi_override: bool,
    pub scan_state: ScanState,
    pub blob_uuid: Option<String>,
    pub sha256_hex: Option<String>,
    pub quarantined: bool,
    #[serde(default)]
    pub scan_engine: Option<String>,
    #[serde(default)]
    pub scan_signature_version: Option<String>,
    #[serde(default)]
    pub scan_threat_name: Option<String>,
    #[serde(default)]
    pub scan_detail: Option<String>,
    #[serde(default)]
    pub scanned_at_ms: Option<i64>,
}

/// Quarantined attachment view item surfaced in the Security Center Quarantine tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub attachment_id: String,
    pub message_id: String,
    pub account_id: String,
    pub message_subject: String,
    pub sender_address: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256_hex: Option<String>,
    pub threat_name: Option<String>,
    pub scan_engine: Option<String>,
    pub scan_detail: Option<String>,
    pub scanned_at_ms: Option<i64>,
    pub blob_uuid: Option<String>,
}

/// Type of queued offline mutation (`pending_actions` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingActionKind {
    MarkRead,
    MarkUnread,
    SetStarred,
    MoveFolder,
    DeleteMessage,
    SendDraft,
}

/// Idempotent offline action queued for Phase 2 protocol replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAction {
    pub id: String,
    pub account_id: String,
    pub message_id: String,
    pub kind: PendingActionKind,
    pub payload_json: String,
    pub idempotency_key: String,
    pub attempts: u32,
    pub created_at_ms: i64,
}

/// Persisted desktop notification dispatch record (`notification_outbox` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationOutboxRecord {
    pub id: String,
    pub account_id: String,
    pub message_id: String,
    pub dispatched: bool,
    pub created_at_ms: i64,
}

/// Transport encryption requirement for IMAP/SMTP endpoints (never plain cleartext).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsMode {
    ImplicitTls,
    StartTls,
}

/// Authentication mechanism for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMode {
    OAuth2Pkce,
    AppPassword,
}

/// Persisted server endpoint settings for an email account (`account_endpoints` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEndpointRecord {
    pub account_id: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_tls: TlsMode,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_tls: TlsMode,
    pub auth_mode: AuthMode,
    pub oauth_client_id: Option<String>,
    pub oauth_testing_mode: bool,
    pub sent_folder_override: Option<String>,
}

/// Tracked transient/permanent sync failure (`sync_failures` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFailureRecord {
    pub id: String,
    pub account_id: String,
    pub folder_id: String,
    pub uid: Option<u32>,
    pub error_kind: String,
    pub attempts: u32,
    pub next_retry_at_ms: i64,
    pub last_error: String,
}

/// State machine for idempotent outbound queue (`outbound_queue` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboundSendStatus {
    DelayedUndo,
    Ready,
    Sending,
    SentNeedsAppend,
    Completed,
    Cancelled,
    Failed,
}

/// Persisted outbound email send item supporting 0-30 s undo and Sent APPEND recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundQueueRecord {
    pub id: String,
    pub account_id: String,
    pub idempotency_key: String,
    pub from_address: String,
    pub recipients_json: String,
    pub subject: String,
    pub raw_blob_uuid: String,
    pub smtp_message_id: String,
    pub status: OutboundSendStatus,
    pub send_after_ms: i64,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub created_at_ms: i64,
}

/// Composite remote-content whitelist rule binding `(sender_key, resource_origin)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteWhitelistRule {
    pub id: String,
    pub sender_key: String,
    pub resource_origin: String,
    pub is_shared_cdn: bool,
    pub created_at_ms: i64,
}

/// Composer body authoring format (`ui_design_plan_v1.1.md` §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ComposeBodyMode {
    PlainText,
    #[default]
    Markdown,
}

/// Global keyboard shortcut scheme (`ui_design_plan_v1.1.md` §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ShortcutScheme {
    #[default]
    Default,
    Gmail,
}

/// Draft attachment metadata persisted inside `drafts.attachments_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftAttachmentEntry {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub source_blob_uuid: Option<String>,
    pub keep_image_metadata: bool,
    pub scan_state: ScanState,
}

/// Encrypted email draft persisted in SQLCipher `drafts` + AEAD `BlobKind::Draft`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftRecord {
    pub id: String,
    pub account_id: String,
    pub reply_to_message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references_header: Option<String>,
    pub to_json: String,
    pub cc_json: String,
    pub bcc_json: String,
    pub subject: String,
    pub body_mode: ComposeBodyMode,
    pub body_blob_uuid: Option<String>,
    pub attachments_json: String,
    pub utc_date: bool,
    pub strip_exif_default: bool,
    pub updated_at_ms: i64,
}

/// Reading pane dock placement (`ui_design_plan_v1.1.md` §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ReadingPaneLayout {
    #[default]
    Right,
    Bottom,
    Off,
}

fn default_true() -> bool {
    true
}

fn default_remote_image_cache_max_mib() -> u32 {
    128
}

fn default_full_sync_throttle_ms() -> u16 {
    120
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FullSyncBodyPolicy {
    #[default]
    HeadersOnly,
    RecentBodiesDays(u32),
    AllBodies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BulkSyncRunStatus {
    #[default]
    Idle,
    Running,
    Paused,
    ThrottledBackoff,
    Completed,
    Error,
}

impl BulkSyncRunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BulkSyncRunStatus::Idle => "Idle",
            BulkSyncRunStatus::Running => "Running",
            BulkSyncRunStatus::Paused => "Paused",
            BulkSyncRunStatus::ThrottledBackoff => "ThrottledBackoff",
            BulkSyncRunStatus::Completed => "Completed",
            BulkSyncRunStatus::Error => "Error",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "Running" => BulkSyncRunStatus::Running,
            "Paused" => BulkSyncRunStatus::Paused,
            "ThrottledBackoff" => BulkSyncRunStatus::ThrottledBackoff,
            "Completed" => BulkSyncRunStatus::Completed,
            "Error" => BulkSyncRunStatus::Error,
            _ => BulkSyncRunStatus::Idle,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderSyncStateRecord {
    pub folder_id: String,
    pub account_id: String,
    pub uid_validity: u32,
    pub remote_exists: u32,
    pub synced_headers: u32,
    pub synced_bodies: u32,
    pub lowest_synced_uid: Option<u32>,
    pub last_seq_hint: Option<u32>,
    pub headers_complete: bool,
    pub bodies_complete: bool,
    pub status: BulkSyncRunStatus,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

/// Lightweight row projection for O(1) virtual scrolling across 100k-500k+ messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageListItem {
    pub id: String,
    pub account_id: String,
    pub folder_id: String,
    pub uid: Option<u32>,
    pub thread_id: String,
    pub thread_count: u32,
    pub subject: String,
    pub sender_name: String,
    pub sender_address: String,
    pub date_epoch_ms: i64,
    pub time_label: String,
    pub date_group: String,
    pub preview: String,
    pub tags_json: String,
    pub unread: bool,
    pub starred: bool,
    pub has_attachments: bool,
    pub phishing_warning: bool,
    pub has_raw_blob: bool,
}

/// Filter specification shared between SQL deferred-join pagination and virtual list state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct MessageListQuerySpec {
    pub account_id: Option<String>,
    pub folder_id: Option<String>,
    pub search_query: String,
    pub filter_unread: bool,
    pub filter_starred: bool,
    pub filter_attachments: bool,
    pub filter_security: bool,
    pub active_tag: Option<String>,
    pub sender_domains: Vec<String>,
    pub server_uid_filter: Option<Vec<u32>>,
    pub group_by_thread: bool,
}

fn default_sidebar_width_px() -> u16 {
    248
}

fn default_list_width_px() -> u16 {
    360
}

fn default_ui_zoom_percent() -> u16 {
    100
}

fn default_window_width_px() -> u16 {
    1280
}

fn default_window_height_px() -> u16 {
    820
}

/// Main window launch geometry behavior configured in Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowStartupMode {
    /// Remember last window size, position, and maximized state.
    #[default]
    RememberLast,
    /// Always open the main window maximized.
    AlwaysMaximized,
    /// Always open centered at default 1280×820 logical pixels.
    DefaultSize,
}

/// Checks whether a candidate window rectangle has enough visible overlap (`>= 80 px`
/// on each axis) with at least one connected display `(x, y, width, height)`.
pub fn window_rect_visible_on_displays(
    x: i32,
    y: i32,
    width: u16,
    height: u16,
    displays: &[(i32, i32, i32, i32)],
) -> bool {
    if displays.is_empty() {
        return false;
    }
    let w = i64::from(width);
    let h = i64::from(height);
    let x1 = i64::from(x);
    let y1 = i64::from(y);
    let x2 = x1 + w;
    let y2 = y1 + h;
    displays.iter().any(|&(dx, dy, dw, dh)| {
        let dx1 = i64::from(dx);
        let dy1 = i64::from(dy);
        let dx2 = dx1 + i64::from(dw.max(0));
        let dy2 = dy1 + i64::from(dh.max(0));
        let overlap_w = x2.min(dx2) - x1.max(dx1);
        let overlap_h = y2.min(dy2) - y1.max(dy1);
        overlap_w >= 80 && overlap_h >= 80
    })
}

/// Clamps persisted main window width to safe bounds (`720..=3840` px).
pub fn clamp_window_width_px(width: u16) -> u16 {
    width.clamp(720, 3840)
}

/// Clamps persisted main window height to safe bounds (`520..=2160` px).
pub fn clamp_window_height_px(height: u16) -> u16 {
    height.clamp(520, 2160)
}

/// Canonical allowed UI chrome zoom percentages (`ui_design_plan_v1.1.md` §9.4).
pub const UI_ZOOM_STEPS: &[u16] = &[90, 100, 110, 125, 150];

/// Clamps sidebar width to `ui_design_plan_v1.1.md` §3.2 bounds (`200..=320` px).
pub fn clamp_sidebar_width_px(width: u16) -> u16 {
    width.clamp(200, 320)
}

/// Clamps message list width to `ui_design_plan_v1.1.md` §3.2 bounds (`300..=480` px).
pub fn clamp_list_width_px(width: u16) -> u16 {
    width.clamp(300, 480)
}

/// Steps UI zoom to the nearest allowed percentage (`90 / 100 / 110 / 125 / 150`).
pub fn step_ui_zoom_percent(current: u16, delta: i8) -> u16 {
    let idx = UI_ZOOM_STEPS
        .iter()
        .enumerate()
        .min_by_key(|(_, step)| (**step).abs_diff(current))
        .map(|(i, _)| i)
        .unwrap_or(1);
    let next = if delta > 0 {
        (idx + 1).min(UI_ZOOM_STEPS.len() - 1)
    } else if delta < 0 {
        idx.saturating_sub(1)
    } else {
        1
    };
    UI_ZOOM_STEPS[next]
}

/// User interface language preference (`en` / `zh-CN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiLanguage {
    #[default]
    En,
    ZhCn,
}

impl UiLanguage {
    pub fn is_zh(self) -> bool {
        matches!(self, UiLanguage::ZhCn)
    }

    pub fn toggle(self) -> Self {
        match self {
            UiLanguage::En => UiLanguage::ZhCn,
            UiLanguage::ZhCn => UiLanguage::En,
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            UiLanguage::En => "EN",
            UiLanguage::ZhCn => "中文",
        }
    }
}

/// User theme preference supporting OS Follow-System sync and explicit Light/Dark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    System,
    Light,
    Dark,
}

/// Persisted user appearance, shortcut, outbound privacy, and memory preferences.
/// Global outbound proxy transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProxyMode {
    #[default]
    Disabled,
    Http,
    Socks5,
}

/// Global outbound proxy configuration (`proxy_password` is NEVER stored in plaintext JSON;
/// it is AEAD-sealed inside `app_secrets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default)]
    pub mode: ProxyMode,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default = "default_proxy_bypass_list")]
    pub bypass_list: Vec<String>,
}

fn default_proxy_port() -> u16 {
    7890
}

fn default_proxy_bypass_list() -> Vec<String> {
    vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ]
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            mode: ProxyMode::Disabled,
            host: String::new(),
            port: default_proxy_port(),
            username: None,
            has_password: false,
            bypass_list: default_proxy_bypass_list(),
        }
    }
}

/// Custom or encrypted DNS resolver mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DnsMode {
    #[default]
    System,
    PlainUdp,
    DoT,
    DoH,
}

/// DNS resolver configuration (`PlainUdp`, RFC 7858 `DoT`, or RFC 8484 `DoH`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub mode: DnsMode,
    #[serde(default)]
    pub servers: Vec<String>,
    /// Optional TLS SNI hostname override when connecting to an IP-addressed DoT server (e.g. `cloudflare-dns.com`).
    #[serde(default)]
    pub dot_tls_server_name: Option<String>,
    /// Optional bootstrap IP literal(s) when a DoH/DoT endpoint is itself a domain name.
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
}

/// Backup destination backend kind (`v2.9.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BackupTargetKind {
    #[default]
    Local,
    S3,
    WebDav,
}

/// Optional automatic backup schedule (`ManualOnly` by default — zero unprompted egress).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BackupScheduleKind {
    #[default]
    ManualOnly,
    Daily,
    EveryThreeDays,
    Weekly,
}

impl BackupScheduleKind {
    pub fn interval_ms(self) -> Option<i64> {
        match self {
            BackupScheduleKind::ManualOnly => None,
            BackupScheduleKind::Daily => Some(86_400_000),
            BackupScheduleKind::EveryThreeDays => Some(3 * 86_400_000),
            BackupScheduleKind::Weekly => Some(7 * 86_400_000),
        }
    }
}

fn default_backup_retention() -> u16 {
    7
}

fn default_s3_region() -> String {
    "auto".to_owned()
}

fn default_s3_prefix() -> String {
    "tmail-backup".to_owned()
}

/// Persisted non-secret backup configuration (passphrase / S3 secret / WebDAV password
/// are stored separately inside AEAD-encrypted `app_secrets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub target_kind: BackupTargetKind,
    #[serde(default)]
    pub schedule: BackupScheduleKind,
    #[serde(default = "default_backup_retention")]
    pub retention_count: u16,
    #[serde(default)]
    pub include_quarantine: bool,
    #[serde(default)]
    pub has_passphrase: bool,
    // Local directory target
    #[serde(default)]
    pub local_dir: String,
    // S3-compatible object storage
    #[serde(default)]
    pub s3_endpoint: String,
    #[serde(default = "default_s3_region")]
    pub s3_region: String,
    #[serde(default)]
    pub s3_bucket: String,
    #[serde(default = "default_s3_prefix")]
    pub s3_prefix: String,
    #[serde(default)]
    pub s3_access_key_id: String,
    #[serde(default)]
    pub s3_has_secret_key: bool,
    #[serde(default = "default_true")]
    pub s3_force_path_style: bool,
    #[serde(default)]
    pub s3_allow_lan_http: bool,
    // WebDAV
    #[serde(default)]
    pub webdav_base_url: String,
    #[serde(default)]
    pub webdav_username: String,
    #[serde(default)]
    pub webdav_has_password: bool,
    #[serde(default)]
    pub webdav_bearer_auth: bool,
    #[serde(default)]
    pub webdav_allow_lan_http: bool,
    // Telemetry (pure local metadata)
    #[serde(default)]
    pub last_backup_at_ms: Option<i64>,
    #[serde(default)]
    pub last_backup_snapshot_id: Option<String>,
    #[serde(default)]
    pub last_backup_status: Option<String>,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            target_kind: BackupTargetKind::Local,
            schedule: BackupScheduleKind::ManualOnly,
            retention_count: default_backup_retention(),
            include_quarantine: false,
            has_passphrase: false,
            local_dir: String::new(),
            s3_endpoint: String::new(),
            s3_region: default_s3_region(),
            s3_bucket: String::new(),
            s3_prefix: default_s3_prefix(),
            s3_access_key_id: String::new(),
            s3_has_secret_key: false,
            s3_force_path_style: true,
            s3_allow_lan_http: false,
            webdav_base_url: String::new(),
            webdav_username: String::new(),
            webdav_has_password: false,
            webdav_bearer_auth: false,
            webdav_allow_lan_http: false,
            last_backup_at_ms: None,
            last_backup_snapshot_id: None,
            last_backup_status: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettingsRecord {
    pub dark_mode: bool,
    #[serde(default)]
    pub theme_mode: Option<ThemePreference>,
    pub radius_base: u8,
    pub monochrome_folder_icons: bool,
    pub shortcut_scheme: ShortcutScheme,
    pub undo_send_delay_secs: u8,
    pub utc_date_enabled: bool,
    pub strip_x_mailer: bool,
    pub strip_exif_default: bool,
    pub privacy_notifications: bool,
    #[serde(default = "default_true")]
    pub notification_sound: bool,
    #[serde(default = "default_true")]
    pub notification_popup: bool,
    #[serde(default = "default_true")]
    pub notification_fullscreen_sound_only: bool,
    pub compose_in_tab: bool,
    pub background_body_precache: bool,
    #[serde(default)]
    pub prerender_new_mail_on_sync: bool,
    #[serde(default)]
    pub high_contrast: bool,
    #[serde(default)]
    pub onboarding_dismissed: bool,
    #[serde(default)]
    pub auto_sync_idle: bool,
    #[serde(default)]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub update_manifest_url: String,
    #[serde(default)]
    pub dark_html_adapt: bool,
    #[serde(default)]
    pub threaded_view: bool,
    #[serde(default = "default_sidebar_width_px")]
    pub sidebar_width_px: u16,
    #[serde(default = "default_list_width_px")]
    pub list_width_px: u16,
    #[serde(default)]
    pub reading_pane_layout: ReadingPaneLayout,
    #[serde(default = "default_ui_zoom_percent")]
    pub ui_zoom_percent: u16,
    #[serde(default = "default_window_width_px")]
    pub window_width_px: u16,
    #[serde(default = "default_window_height_px")]
    pub window_height_px: u16,
    #[serde(default)]
    pub window_startup_mode: WindowStartupMode,
    #[serde(default)]
    pub window_x_px: Option<i32>,
    #[serde(default)]
    pub window_y_px: Option<i32>,
    #[serde(default)]
    pub window_maximized: bool,
    #[serde(default)]
    pub use_system_titlebar: bool,
    #[serde(default)]
    pub extract_verification_codes: bool,
    #[serde(default = "default_true")]
    pub cache_loaded_remote_images: bool,
    #[serde(default = "default_remote_image_cache_max_mib")]
    pub remote_image_cache_max_mib: u32,
    #[serde(default)]
    pub full_background_sync: bool,
    #[serde(default)]
    pub full_sync_body_policy: FullSyncBodyPolicy,
    #[serde(default)]
    pub full_sync_include_spam_trash: bool,
    #[serde(default = "default_full_sync_throttle_ms")]
    pub full_sync_throttle_ms: u16,
    #[serde(default)]
    pub language: UiLanguage,
    /// Optional explicit path to a local CLI AV scanner (e.g. third-party scanner or clamscan).
    #[serde(default)]
    pub custom_av_cli_path: Option<String>,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub backup: BackupConfig,
    #[serde(default)]
    pub message_density: crate::presentation::MessageDensity,
}

impl Default for AppSettingsRecord {
    fn default() -> Self {
        Self {
            dark_mode: false,
            theme_mode: None,
            radius_base: 10,
            monochrome_folder_icons: false,
            shortcut_scheme: ShortcutScheme::Default,
            undo_send_delay_secs: 5,
            utc_date_enabled: true,
            strip_x_mailer: true,
            strip_exif_default: true,
            privacy_notifications: true,
            notification_sound: true,
            notification_popup: true,
            notification_fullscreen_sound_only: true,
            compose_in_tab: true,
            background_body_precache: false,
            prerender_new_mail_on_sync: false,
            high_contrast: false,
            onboarding_dismissed: false,
            auto_sync_idle: false,
            auto_check_updates: false,
            update_manifest_url: String::new(),
            dark_html_adapt: false,
            threaded_view: false,
            sidebar_width_px: default_sidebar_width_px(),
            list_width_px: default_list_width_px(),
            reading_pane_layout: ReadingPaneLayout::Right,
            ui_zoom_percent: default_ui_zoom_percent(),
            window_width_px: default_window_width_px(),
            window_height_px: default_window_height_px(),
            window_startup_mode: WindowStartupMode::RememberLast,
            window_x_px: None,
            window_y_px: None,
            window_maximized: false,
            use_system_titlebar: false,
            extract_verification_codes: false,
            cache_loaded_remote_images: true,
            remote_image_cache_max_mib: default_remote_image_cache_max_mib(),
            full_background_sync: false,
            full_sync_body_policy: FullSyncBodyPolicy::HeadersOnly,
            full_sync_include_spam_trash: false,
            full_sync_throttle_ms: default_full_sync_throttle_ms(),
            language: UiLanguage::En,
            custom_av_cli_path: None,
            proxy: ProxyConfig::default(),
            dns: DnsConfig::default(),
            backup: BackupConfig::default(),
            message_density: crate::presentation::MessageDensity::Comfortable,
        }
    }
}

/// Persisted OpenPGP key metadata (`pgp_keys` table; private keys AEAD-sealed separately).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgpKeyRecord {
    pub id: String,
    pub account_id: String,
    pub email: String,
    pub fingerprint_hex: String,
    pub algorithm: String,
    pub public_key_armor: String,
    pub has_private_key: bool,
    pub created_at_ms: i64,
}

/// Persisted S/MIME 4.0 X.509 certificate metadata (`smime_certs` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmimeCertRecord {
    pub id: String,
    pub account_id: String,
    pub email: String,
    pub subject_cn: String,
    pub issuer_cn: String,
    pub serial_hex: String,
    pub fingerprint_sha256: String,
    pub algorithm: String,
    pub cert_pem: String,
    pub has_private_key: bool,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub trusted: bool,
    pub created_at_ms: i64,
}

/// Local anti-spam rule category (`spam_rules` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpamRuleKind {
    AllowSender,
    BlockSender,
    AllowDomain,
    BlockDomain,
}

impl SpamRuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowSender => "allow_sender",
            Self::BlockSender => "block_sender",
            Self::AllowDomain => "allow_domain",
            Self::BlockDomain => "block_domain",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow_sender" => Some(Self::AllowSender),
            "block_sender" => Some(Self::BlockSender),
            "allow_domain" => Some(Self::AllowDomain),
            "block_domain" => Some(Self::BlockDomain),
            _ => None,
        }
    }
}

/// Deterministic sender/domain allow or block rule for local spam filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamRuleRecord {
    pub id: String,
    pub kind: SpamRuleKind,
    pub pattern: String,
    pub created_at_ms: i64,
}

/// Summary statistics of the local SQLCipher Bayesian spam model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpamModelStats {
    pub total_spam_docs: u64,
    pub total_ham_docs: u64,
    pub vocab_size: u64,
}

/// Sync protocol kind for a configured mail account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AccountProtocol {
    #[default]
    ImapSmtp,
    Jmap,
}

impl AccountProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImapSmtp => "imap_smtp",
            Self::Jmap => "jmap",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "jmap" => Self::Jmap,
            _ => Self::ImapSmtp,
        }
    }
}

/// Persisted JMAP (RFC 8620/8621) endpoint & discovered capability URIs (`jmap_endpoints` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapEndpointRecord {
    pub account_id: String,
    pub session_url: String,
    pub api_url: String,
    pub download_url: String,
    #[serde(default)]
    pub upload_url: String,
    pub primary_account_id: String,
    pub username: String,
    pub updated_at_ms: i64,
}

/// Persisted cross-account incremental sync state & failure backoff cursor (`sync_cursors` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursorRecord {
    pub account_id: String,
    pub protocol: AccountProtocol,
    pub mailbox_state: Option<String>,
    pub email_state: Option<String>,
    pub last_sync_ms: i64,
    pub consecutive_failures: u32,
    pub backoff_until_ms: i64,
    pub last_error: Option<String>,
}

/// Per-account verified sender aliases and email signature (`account_identities` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountIdentityRecord {
    pub account_id: String,
    pub aliases_json: String,
    pub signature_text: String,
    pub signature_enabled: bool,
    pub updated_at_ms: i64,
}

impl AccountIdentityRecord {
    pub fn default_for(account_id: impl Into<String>) -> Self {
        Self {
            account_id: account_id.into(),
            aliases_json: "[]".to_owned(),
            signature_text: String::new(),
            signature_enabled: false,
            updated_at_ms: 0,
        }
    }

    pub fn parsed_aliases(&self) -> Vec<String> {
        crate::presentation::parse_message_tags_json(&self.aliases_json)
    }
}

/// Validates and deduplicates a comma/semicolon/newline-separated list of sender alias emails.
pub fn parse_and_validate_aliases(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split([',', ';', '\n']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let (local, domain) = lower
            .split_once('@')
            .ok_or_else(|| format!("Invalid alias email address: `{trimmed}`"))?;
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || lower.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!("Invalid alias email address: `{trimmed}`"));
        }
        if !out.contains(&lower) {
            out.push(lower);
        }
    }
    Ok(out)
}

/// Supported local zero-egress mail filter actions (`mail_filter_rules` table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailFilterActionKind {
    MoveToFolder,
    AddTag,
    MarkRead,
    Star,
    Archive,
}

impl MailFilterActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MoveToFolder => "move_to_folder",
            Self::AddTag => "add_tag",
            Self::MarkRead => "mark_read",
            Self::Star => "star",
            Self::Archive => "archive",
        }
    }

    pub fn from_db(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "move_to_folder" => Self::MoveToFolder,
            "add_tag" => Self::AddTag,
            "mark_read" => Self::MarkRead,
            "star" => Self::Star,
            _ => Self::Archive,
        }
    }
}

/// Local zero-egress automatic mail sorting rule (`mail_filter_rules` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailFilterRuleRecord {
    pub id: String,
    pub account_id: Option<String>,
    pub name: String,
    pub enabled: bool,
    pub match_from: String,
    pub match_subject: String,
    pub require_attachment: bool,
    pub action_kind: MailFilterActionKind,
    pub action_value: String,
    pub created_at_ms: i64,
}

/// Deterministic, zero-regex (ReDoS-free) matcher for local mail filter rules.
pub fn mail_filter_rule_matches(rule: &MailFilterRuleRecord, msg: &MessageRecord) -> bool {
    if !rule.enabled {
        return false;
    }
    if let Some(ref acct) = rule.account_id {
        if acct != &msg.account_id {
            return false;
        }
    }
    let from_pat = rule.match_from.trim().to_lowercase();
    let subj_pat = rule.match_subject.trim().to_lowercase();
    if from_pat.is_empty() && subj_pat.is_empty() && !rule.require_attachment {
        return false;
    }
    if !from_pat.is_empty() {
        let sender_haystack = format!(
            "{} {}",
            msg.sender_name.to_lowercase(),
            msg.sender_address.to_lowercase()
        );
        if !sender_haystack.contains(&from_pat) {
            return false;
        }
    }
    if !subj_pat.is_empty() && !msg.subject.to_lowercase().contains(&subj_pat) {
        return false;
    }
    if rule.require_attachment && !msg.has_attachments {
        return false;
    }
    true
}

impl AppSettingsRecord {
    /// Resolves effective dark mode taking `ThemePreference::System` and legacy `dark_mode` into account.
    pub fn effective_dark_mode(&self, system_is_dark: bool) -> bool {
        match self.theme_mode {
            Some(ThemePreference::System) => system_is_dark,
            Some(ThemePreference::Dark) => true,
            Some(ThemePreference::Light) => false,
            None => self.dark_mode,
        }
    }

    /// Returns the active normalized preference, preserving legacy `dark_mode` if unset.
    pub fn resolved_theme_preference(&self) -> ThemePreference {
        match self.theme_mode {
            Some(pref) => pref,
            None if self.dark_mode => ThemePreference::Dark,
            None => ThemePreference::Light,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_rect_visibility_check_guards_offscreen_monitors() {
        let displays = vec![(0, 0, 1920, 1080)];
        assert!(window_rect_visible_on_displays(100, 100, 1280, 820, &displays));
        assert!(window_rect_visible_on_displays(-1100, 50, 1280, 820, &displays));
        assert!(!window_rect_visible_on_displays(2500, 100, 1280, 820, &displays));
        assert!(!window_rect_visible_on_displays(1900, 100, 1280, 820, &displays));
        assert!(!window_rect_visible_on_displays(100, 100, 1280, 820, &[]));
    }

    #[test]
    fn theme_preference_backward_compatible_with_legacy_settings_json() {
        let legacy_json = r#"{
            "dark_mode": true,
            "radius_base": 10,
            "monochrome_folder_icons": false,
            "shortcut_scheme": "Default",
            "undo_send_delay_secs": 5,
            "utc_date_enabled": true,
            "strip_x_mailer": true,
            "strip_exif_default": true,
            "privacy_notifications": true,
            "compose_in_tab": true,
            "background_body_precache": false
        }"#;
        let mut parsed: AppSettingsRecord =
            serde_json::from_str(legacy_json).expect("legacy settings deserialize");
        assert_eq!(parsed.theme_mode, None);
        assert!(!parsed.prerender_new_mail_on_sync);
        assert!(parsed.effective_dark_mode(false));
        assert_eq!(parsed.resolved_theme_preference(), ThemePreference::Dark);

        parsed.theme_mode = Some(ThemePreference::System);
        assert!(parsed.effective_dark_mode(true));
        assert!(!parsed.effective_dark_mode(false));
        assert_eq!(parsed.resolved_theme_preference(), ThemePreference::System);
    }

    #[test]
    fn alias_validation_and_mail_filter_matcher_work() {
        let aliases = parse_and_validate_aliases("Alice@Example.com, sales@example.com;\nalice@example.com")
            .expect("valid aliases");
        assert_eq!(aliases, vec!["alice@example.com", "sales@example.com"]);
        assert!(parse_and_validate_aliases("not-an-email").is_err());
        assert!(parse_and_validate_aliases("@example.com").is_err());
        assert!(parse_and_validate_aliases("a@bad domain.com").is_err());

        let msg = MessageRecord {
            id: "m1".to_owned(),
            account_id: "acct-1".to_owned(),
            folder_id: "acct-1:inbox".to_owned(),
            uid: Some(1),
            gm_msgid: None,
            gm_thrid: None,
            message_id: None,
            in_reply_to: None,
            references_header: None,
            thread_id: "t1".to_owned(),
            subject: "Monthly Invoice #42".to_owned(),
            sender_name: "Billing Bot".to_owned(),
            sender_address: "billing@vendor.io".to_owned(),
            recipients_json: "[]".to_owned(),
            date_epoch_ms: 1000,
            time_label: "10:00".to_owned(),
            date_group: "Today".to_owned(),
            preview: "See attached".to_owned(),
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
            raw_blob_uuid: None,
            reparse_version: 1,
        };
        let empty_rule = MailFilterRuleRecord {
            id: "r0".to_owned(),
            account_id: None,
            name: "Empty".to_owned(),
            enabled: true,
            match_from: "   ".to_owned(),
            match_subject: String::new(),
            require_attachment: false,
            action_kind: MailFilterActionKind::Archive,
            action_value: String::new(),
            created_at_ms: 1,
        };
        assert!(!mail_filter_rule_matches(&empty_rule, &msg));

        let match_rule = MailFilterRuleRecord {
            id: "r1".to_owned(),
            account_id: Some("acct-1".to_owned()),
            name: "Invoices".to_owned(),
            enabled: true,
            match_from: "vendor.io".to_owned(),
            match_subject: "invoice".to_owned(),
            require_attachment: true,
            action_kind: MailFilterActionKind::AddTag,
            action_value: "Finance".to_owned(),
            created_at_ms: 2,
        };
        assert!(mail_filter_rule_matches(&match_rule, &msg));

        let wrong_acct = MailFilterRuleRecord {
            account_id: Some("acct-2".to_owned()),
            ..match_rule.clone()
        };
        assert!(!mail_filter_rule_matches(&wrong_acct, &msg));
    }
}

/// Recurrence cadence for local `CalendarEventRecord` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RecurrenceKind {
    #[default]
    None,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

impl RecurrenceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Daily => "Daily",
            Self::Weekly => "Weekly",
            Self::Monthly => "Monthly",
            Self::Yearly => "Yearly",
        }
    }

    pub fn from_db_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "daily" => Self::Daily,
            "weekly" => Self::Weekly,
            "monthly" => Self::Monthly,
            "yearly" => Self::Yearly,
            _ => Self::None,
        }
    }
}

/// Local SQLCipher-encrypted contact entry (zero remote avatar fetching).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub phone: String,
    pub organization: String,
    pub group_name: String,
    pub notes: String,
    pub local_avatar_path: Option<String>,
    pub starred: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Local SQLCipher-encrypted calendar event (`start_epoch_ms` / `end_epoch_ms` in UTC ms).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEventRecord {
    pub id: String,
    pub account_id: Option<String>,
    pub title: String,
    pub location: String,
    pub description: String,
    pub start_epoch_ms: i64,
    pub end_epoch_ms: i64,
    pub all_day: bool,
    pub color_index: u8,
    pub recurrence: RecurrenceKind,
    pub reminder_minutes: Option<u32>,
    pub reminder_fired_at_ms: Option<i64>,
    pub source_message_id: Option<String>,
    pub ics_uid: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Lifecycle state for a local encrypted task item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TaskStatus {
    #[default]
    Todo,
    InProgress,
    Done,
}

impl TaskStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Todo => "Todo",
            Self::InProgress => "InProgress",
            Self::Done => "Done",
        }
    }

    pub fn from_db_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "inprogress" | "in_progress" => Self::InProgress,
            "done" | "completed" => Self::Done,
            _ => Self::Todo,
        }
    }
}

/// Priority level for a local encrypted task item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TaskPriority {
    Low,
    #[default]
    Medium,
    High,
}

impl TaskPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }

    pub fn from_db_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Self::Low,
            "high" => Self::High,
            _ => Self::Medium,
        }
    }
}

/// Filter category for the Tasks workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TaskFilter {
    #[default]
    AllOpen,
    Today,
    Upcoming,
    Overdue,
    HighPriority,
    Completed,
}

/// Local SQLCipher-encrypted task / to-do record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub account_id: Option<String>,
    pub title: String,
    pub notes: String,
    pub status: TaskStatus,
    pub priority: TaskPriority,
    pub due_epoch_ms: Option<i64>,
    pub reminder_epoch_ms: Option<i64>,
    pub reminder_fired_at_ms: Option<i64>,
    pub tags_json: String,
    pub source_message_id: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}
