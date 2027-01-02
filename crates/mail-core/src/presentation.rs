//! Framework-agnostic presentation tokens, badges, and view-model specs.

pub mod tokens {
    include!(concat!(env!("OUT_DIR"), "/generated_tokens.rs"));
}

/// Full-pill corner radius token for circular avatars and status chips.
pub const PILL_RADIUS_PX: f32 = 999.0;

use crate::domain::{
    AttachmentRecord, FolderRecord, MailFilterActionKind, MessageRecord, OutboundSendStatus,
    ReadingPaneLayout, ShortcutScheme, SpamRuleKind, UiLanguage,
};
use crate::ipc::{AttachmentMeta, TextSpanBox};
use crate::{EgressCategory, SandboxStatus, ScanState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Zero-allocation bilingual UI string selector (`English` / `简体中文`).
#[inline]
pub const fn tr(lang: UiLanguage, en: &'static str, zh: &'static str) -> &'static str {
    match lang {
        UiLanguage::En => en,
        UiLanguage::ZhCn => zh,
    }
}

/// Localizes built-in system folder labels while preserving user-defined custom folder names.
pub fn localized_folder_label(lang: UiLanguage, kind: FolderKind, fallback: &str) -> String {
    if !lang.is_zh() {
        return fallback.to_owned();
    }
    match kind {
        FolderKind::Inbox => "收件箱".to_owned(),
        FolderKind::Starred => "星标".to_owned(),
        FolderKind::Sent => "已发送".to_owned(),
        FolderKind::Drafts => "草稿箱".to_owned(),
        FolderKind::Archive => "归档".to_owned(),
        FolderKind::Spam => "垃圾邮件".to_owned(),
        FolderKind::Trash => "废纸篓".to_owned(),
        FolderKind::Custom => fallback.to_owned(),
    }
}

/// Semantic tone of a status badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BadgeTone {
    /// Positive, verified outcome (`EngineVerifiedNoDetection` only).
    Success,
    /// Informational, no claim of safety.
    Neutral,
    /// Attention needed, degraded assurance.
    Warning,
    /// Confirmed threat.
    Danger,
    /// Privacy-related notice.
    Privacy,
    /// General information.
    Info,
}

/// Static badge descriptor for UI display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusBadge {
    pub tone: BadgeTone,
    pub icon: &'static str,
    pub label: &'static str,
}

impl From<ScanState> for StatusBadge {
    fn from(state: ScanState) -> Self {
        match state {
            ScanState::EngineVerifiedNoDetection => StatusBadge {
                tone: BadgeTone::Success,
                icon: "shield-check",
                label: "Engine verified: no threat detected",
            },
            ScanState::Infected => StatusBadge {
                tone: BadgeTone::Danger,
                icon: "bug",
                label: "Threat detected",
            },
            ScanState::Suspicious => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: "Suspicious content detected",
            },
            ScanState::EngineUnavailable => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: "Scan engine unavailable",
            },
            ScanState::SignatureOutdated => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: "Virus signatures outdated",
            },
            ScanState::ScanError => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: "Scan failed",
            },
            ScanState::OsProtectionPresent => StatusBadge {
                tone: BadgeTone::Neutral,
                icon: "lock",
                label: "OS protection active (not engine verified)",
            },
            ScanState::Unscanned => StatusBadge {
                tone: BadgeTone::Neutral,
                icon: "help-circle",
                label: "Not scanned",
            },
            ScanState::ExternalQuarantinedOrMissing => StatusBadge {
                tone: BadgeTone::Neutral,
                icon: "archive",
                label: "Quarantined externally or missing",
            },
        }
    }
}

impl StatusBadge {
    /// Returns a localized static badge descriptor for `ScanState`.
    pub const fn from_localized(lang: UiLanguage, state: ScanState) -> Self {
        match state {
            ScanState::EngineVerifiedNoDetection => StatusBadge {
                tone: BadgeTone::Success,
                icon: "shield-check",
                label: tr(
                    lang,
                    "Engine verified: no threat detected",
                    "引擎已验证：未发现威胁",
                ),
            },
            ScanState::Infected => StatusBadge {
                tone: BadgeTone::Danger,
                icon: "bug",
                label: tr(lang, "Threat detected", "检测到威胁"),
            },
            ScanState::Suspicious => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: tr(lang, "Suspicious content detected", "检测到可疑内容"),
            },
            ScanState::EngineUnavailable => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: tr(lang, "Scan engine unavailable", "扫描引擎不可用"),
            },
            ScanState::SignatureOutdated => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: tr(lang, "Virus signatures outdated", "病毒库已过期"),
            },
            ScanState::ScanError => StatusBadge {
                tone: BadgeTone::Warning,
                icon: "alert-triangle",
                label: tr(lang, "Scan failed", "扫描失败"),
            },
            ScanState::OsProtectionPresent => StatusBadge {
                tone: BadgeTone::Neutral,
                icon: "lock",
                label: tr(
                    lang,
                    "OS protection active (not engine verified)",
                    "系统实时防护已开启（未经引擎扫描验证）",
                ),
            },
            ScanState::Unscanned => StatusBadge {
                tone: BadgeTone::Neutral,
                icon: "help-circle",
                label: tr(lang, "Not scanned", "未扫描"),
            },
            ScanState::ExternalQuarantinedOrMissing => StatusBadge {
                tone: BadgeTone::Neutral,
                icon: "archive",
                label: tr(
                    lang,
                    "Quarantined externally or missing",
                    "已被外部隔离或文件缺失",
                ),
            },
        }
    }
}

/// Localized label for `ScanState` (replaces raw `{:?}`).
pub const fn scan_state_label(lang: UiLanguage, state: ScanState) -> &'static str {
    StatusBadge::from_localized(lang, state).label
}

/// Localized label for `AccountSyncState`.
pub const fn account_sync_state_label(lang: UiLanguage, state: AccountSyncState) -> &'static str {
    match state {
        AccountSyncState::Synced => tr(lang, "Synced", "已同步"),
        AccountSyncState::Syncing => tr(lang, "Syncing", "同步中"),
        AccountSyncState::Offline => tr(lang, "Offline", "离线"),
        AccountSyncState::NeedsReauth => tr(lang, "Reauth", "需重新授权"),
    }
}

/// Localized label for `EgressCategory`.
pub const fn egress_category_label(lang: UiLanguage, cat: EgressCategory) -> &'static str {
    match cat {
        EgressCategory::MailTransport => tr(lang, "Mail Transport", "邮件收发"),
        EgressCategory::OAuth2 => tr(lang, "OAuth2", "OAuth2 授权"),
        EgressCategory::RemoteImageProxy => tr(lang, "Remote Image", "远程图片"),
        EgressCategory::ManualDkimDns => tr(lang, "Manual DKIM", "手动 DKIM"),
        EgressCategory::ManualUpdateCheck => tr(lang, "Update Check", "检查更新"),
        EgressCategory::CloudBackup => tr(lang, "Cloud Backup", "云端备份"),
        EgressCategory::DnsAndProxy => tr(lang, "DNS & Proxy", "DNS 与代理"),
    }
}

/// Localized label for `OutboundSendStatus`.
pub const fn outbound_status_label(lang: UiLanguage, status: OutboundSendStatus) -> &'static str {
    match status {
        OutboundSendStatus::DelayedUndo => tr(lang, "Delayed Undo", "撤销等待"),
        OutboundSendStatus::Ready => tr(lang, "Ready", "待发送"),
        OutboundSendStatus::Sending => tr(lang, "Sending", "发送中"),
        OutboundSendStatus::SentNeedsAppend => tr(lang, "Sent (Append Pending)", "已发（待归档）"),
        OutboundSendStatus::Completed => tr(lang, "Completed", "已完成"),
        OutboundSendStatus::Cancelled => tr(lang, "Cancelled", "已取消"),
        OutboundSendStatus::Failed => tr(lang, "Failed", "失败"),
    }
}

/// Localized label for `SpamRuleKind`.
pub const fn spam_rule_kind_label(lang: UiLanguage, kind: SpamRuleKind) -> &'static str {
    match kind {
        SpamRuleKind::AllowSender => tr(lang, "Allow Sender", "信任发件人"),
        SpamRuleKind::BlockSender => tr(lang, "Block Sender", "屏蔽发件人"),
        SpamRuleKind::AllowDomain => tr(lang, "Allow Domain", "信任域名"),
        SpamRuleKind::BlockDomain => tr(lang, "Block Domain", "屏蔽域名"),
    }
}

/// Localized label for `MailFilterActionKind`.
pub const fn filter_action_kind_label(lang: UiLanguage, kind: MailFilterActionKind) -> &'static str {
    match kind {
        MailFilterActionKind::MoveToFolder => tr(lang, "Move to Folder", "移至文件夹"),
        MailFilterActionKind::AddTag => tr(lang, "Add Tag", "添加标签"),
        MailFilterActionKind::MarkRead => tr(lang, "Mark Read", "标为已读"),
        MailFilterActionKind::Star => tr(lang, "Star", "加星标"),
        MailFilterActionKind::Archive => tr(lang, "Archive", "归档"),
    }
}

/// Localized label for `ReadingPaneLayout`.
pub const fn reading_pane_layout_label(
    lang: UiLanguage,
    layout: ReadingPaneLayout,
) -> &'static str {
    match layout {
        ReadingPaneLayout::Right => tr(lang, "Right", "右侧"),
        ReadingPaneLayout::Bottom => tr(lang, "Bottom", "底部"),
        ReadingPaneLayout::Off => tr(lang, "Off", "关闭"),
    }
}

/// Localized label for `ShortcutScheme`.
pub const fn shortcut_scheme_label(lang: UiLanguage, scheme: ShortcutScheme) -> &'static str {
    match scheme {
        ShortcutScheme::Default => tr(lang, "Tmail (Default)", "Tmail（默认）"),
        ShortcutScheme::Gmail => tr(lang, "Gmail", "Gmail 风格"),
    }
}

/// Localized label for `SandboxStatus`.
pub const fn sandbox_status_label(lang: UiLanguage, status: SandboxStatus) -> &'static str {
    match status {
        SandboxStatus::Enforced => tr(lang, "Enforced", "强制隔离"),
        SandboxStatus::UnavailableFailClosed => tr(lang, "Fail-Closed", "安全降级"),
    }
}

/// Localized label for known vault protection mode strings (`storage_bridge::VaultPosture`).
pub fn localized_vault_mode_label(lang: UiLanguage, raw: &str) -> String {
    if !lang.is_zh() {
        return raw.to_owned();
    }
    match raw {
        "Vault: DPAPI" => "保险库: DPAPI".to_owned(),
        "Vault: Secret Service" => "保险库: 系统钥匙串".to_owned(),
        "Vault: Argon2id" => "保险库: Argon2id".to_owned(),
        "Vault: Argon2id (Locked PW)" => "保险库: Argon2id（主密码）".to_owned(),
        other if other.starts_with("Vault:") => other.replacen("Vault:", "保险库:", 1),
        other => other.to_owned(),
    }
}

/// Localizes common English `date_group` strings produced by sync engines/fixtures.
pub fn localized_date_group(lang: UiLanguage, raw: &str) -> String {
    if !lang.is_zh() {
        return raw.to_owned();
    }
    match raw {
        "Today" => "今天".to_owned(),
        "Yesterday" => "昨天".to_owned(),
        "Earlier" => "更早".to_owned(),
        "Mailbox" => "邮箱".to_owned(),
        "This Week" => "本周".to_owned(),
        "Last Week" => "上周".to_owned(),
        other => other.to_owned(),
    }
}

/// Localizes common English `time_label` strings produced by sync engines/fixtures.
pub fn localized_time_label(lang: UiLanguage, raw: &str) -> String {
    if !lang.is_zh() {
        return raw.to_owned();
    }
    match raw {
        "Synced" => "已同步".to_owned(),
        "JMAP" => "JMAP".to_owned(),
        "Today" => "今天".to_owned(),
        "Yesterday" => "昨天".to_owned(),
        "Mon" => "周一".to_owned(),
        "Tue" => "周二".to_owned(),
        "Wed" => "周三".to_owned(),
        "Thu" => "周四".to_owned(),
        "Fri" => "周五".to_owned(),
        "Sat" => "周六".to_owned(),
        "Sun" => "周日".to_owned(),
        other => other.to_owned(),
    }
}

/// Formats an honest attachment badge label that includes engine name or threat
/// when known, and never claims a file is "safe" or "clean".
pub fn scan_badge_display(
    state: ScanState,
    engine: Option<&str>,
    threat: Option<&str>,
) -> (StatusBadge, String) {
    scan_badge_display_localized(UiLanguage::En, state, engine, threat)
}

/// Localized honest attachment scan badge helper shared by GPUI and future Iced frontends.
pub fn scan_badge_display_localized(
    lang: UiLanguage,
    state: ScanState,
    engine: Option<&str>,
    threat: Option<&str>,
) -> (StatusBadge, String) {
    let base = StatusBadge::from_localized(lang, state);
    let label = match state {
        ScanState::EngineVerifiedNoDetection => match engine.filter(|e| !e.trim().is_empty()) {
            Some(eng) => {
                if lang.is_zh() {
                    format!("{eng}：未发现威胁")
                } else {
                    format!("{eng}: No threat detected")
                }
            }
            None => tr(
                lang,
                "Engine checked: no threat detected",
                "引擎已扫描：未发现威胁",
            )
            .to_owned(),
        },
        ScanState::Infected => match threat.filter(|t| !t.trim().is_empty()) {
            Some(th) => {
                if lang.is_zh() {
                    format!("已隔离：{th}")
                } else {
                    format!("Quarantined: {th}")
                }
            }
            None => tr(
                lang,
                "Quarantined: threat detected",
                "已隔离：检测到威胁",
            )
            .to_owned(),
        },
        ScanState::Suspicious => tr(
            lang,
            "Suspicious structure or filename",
            "结构或文件名可疑",
        )
        .to_owned(),
        ScanState::Unscanned => tr(
            lang,
            "Unscanned (no per-file receipt)",
            "未扫描（无逐文件回执）",
        )
        .to_owned(),
        ScanState::OsProtectionPresent => tr(
            lang,
            "OS real-time protection active (not scanned here)",
            "系统实时防护开启（客户端未逐文件扫描）",
        )
        .to_owned(),
        ScanState::EngineUnavailable => tr(
            lang,
            "Scan engine unavailable",
            "扫描引擎不可用",
        )
        .to_owned(),
        ScanState::SignatureOutdated => tr(
            lang,
            "Engine signatures outdated",
            "病毒库已过期",
        )
        .to_owned(),
        ScanState::ScanError => tr(
            lang,
            "Scan error (treated as restricted)",
            "扫描异常（按受限处理）",
        )
        .to_owned(),
        ScanState::ExternalQuarantinedOrMissing => tr(
            lang,
            "Quarantined externally or missing",
            "已被外部隔离或文件缺失",
        )
        .to_owned(),
    };
    (base, label)
}

/// Returns the localized display name for a canonical keyboard shortcut action.
pub fn shortcut_name_localized(lang: UiLanguage, action: ActionId) -> &'static str {
    match action {
        ActionId::CommandPalette => tr(lang, "Command Palette", "命令面板"),
        ActionId::NewEmail => tr(lang, "New Email", "写新邮件"),
        ActionId::Reply => tr(lang, "Reply", "回复"),
        ActionId::ReplyAll => tr(lang, "Reply All", "回复全部"),
        ActionId::Forward => tr(lang, "Forward", "转发"),
        ActionId::Archive => tr(lang, "Archive", "归档"),
        ActionId::Delete => tr(lang, "Delete", "删除"),
        ActionId::PrevMessage => tr(lang, "Previous Message", "上一封"),
        ActionId::NextMessage => tr(lang, "Next Message", "下一封"),
        ActionId::ToggleStar => tr(lang, "Toggle Star", "切换星标"),
        ActionId::ToggleRead => tr(lang, "Toggle Read", "切换已读/未读"),
        ActionId::SearchList => tr(lang, "Search Mail", "搜索邮件"),
        ActionId::SearchGlobal => tr(lang, "Global Search", "全局搜索"),
        ActionId::TogglePlainHtml => tr(lang, "Plain Text / HTML", "纯文本 / HTML"),
        ActionId::ToggleSidebar => tr(lang, "Toggle Sidebar", "切换侧边栏"),
        ActionId::ToggleReadingPane => tr(lang, "Cycle Reading Pane", "切换阅读窗格位置"),
        ActionId::FocusNextRegion => tr(lang, "Focus Next Region", "焦点移至下一区域"),
        ActionId::FocusPrevRegion => tr(lang, "Focus Prev Region", "焦点移至上一区域"),
        ActionId::OpenInNewTab => tr(lang, "Open in New Tab", "在新标签页打开"),
        ActionId::ZoomIn => tr(lang, "Zoom In", "放大正文"),
        ActionId::ZoomOut => tr(lang, "Zoom Out", "缩小正文"),
        ActionId::ZoomReset => tr(lang, "Reset Zoom", "重置正文缩放"),
        ActionId::UiZoomIn => tr(lang, "UI Zoom In", "放大界面"),
        ActionId::UiZoomOut => tr(lang, "UI Zoom Out", "缩小界面"),
        ActionId::UiZoomReset => tr(lang, "Reset UI Zoom", "重置界面缩放"),
        ActionId::SwitchMailbox => tr(lang, "Switch to Mailbox", "切换到邮箱"),
        ActionId::SwitchCalendar => tr(lang, "Switch to Calendar", "切换到日历"),
        ActionId::SwitchTasks => tr(lang, "Switch to Tasks", "切换到任务"),
        ActionId::SwitchContacts => tr(lang, "Switch to Contacts", "切换到联系人"),
    }
}

/// Inserts a standard `-- ` email signature into a draft body idempotently.
pub fn compose_body_with_signature(body: &str, signature: &str) -> String {
    let sig = signature.trim();
    if sig.is_empty() {
        return body.to_owned();
    }
    let block = format!("-- \n{sig}");
    if body.contains(&block) {
        return body.to_owned();
    }
    if body.trim().is_empty() {
        format!("\n\n{block}")
    } else {
        format!("{}\n\n{block}", body.trim_end())
    }
}

/// WCAG 2.1 contrast ratio between two sRGB colors (`1.0..=21.0`).
pub fn wcag_contrast_ratio(a: tokens::RgbColor, b: tokens::RgbColor) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn relative_luminance(c: tokens::RgbColor) -> f64 {
    fn channel(v: u8) -> f64 {
        let s = v as f64 / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
}

/// Account synchronization state surfaced in the folder sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AccountSyncState {
    #[default]
    Synced,
    Syncing,
    Offline,
    NeedsReauth,
}

/// Row density mode for the message list (`ui_design_plan_v1.1.md` §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MessageDensity {
    #[default]
    Comfortable,
    Compact,
    List,
}

impl MessageDensity {
    /// Logical row height in pixels (`84 / 60 / 34`).
    pub const fn row_height_px(self) -> u16 {
        match self {
            MessageDensity::Comfortable => 84,
            MessageDensity::Compact => 60,
            MessageDensity::List => 34,
        }
    }
}

/// Role of a mailbox folder in the unified or per-account tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FolderKind {
    Inbox,
    Starred,
    Sent,
    Archive,
    Spam,
    Trash,
    Drafts,
    Custom,
}

/// Folder item displayed in the navigation sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderNode {
    pub id: String,
    pub label: String,
    pub kind: FolderKind,
    pub unread_count: u32,
    pub total_count: u32,
}

/// View model for one row in the virtualized message list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRow {
    pub id: String,
    pub account_id: String,
    pub sender_name: String,
    pub sender_address: String,
    pub subject: String,
    pub preview: String,
    pub time_label: String,
    pub date_group: String,
    pub unread: bool,
    pub has_attachments: bool,
    pub phishing_warning: bool,
    pub scan_state: Option<ScanState>,
}

/// Responsive viewport breakpoint tiers (`ui_design_plan_v1.1.md` §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResponsiveBreakpoint {
    /// >= 1440 px: 5 zones (rail + full sidebar + list + reader).
    Xl,
    /// 1180..1440 px: tightened sidebar (216 px) + list (320 px).
    L,
    /// 900..1180 px: sidebar collapses into activity rail + overlay drawer.
    M,
    /// < 900 px (down to 720x520): single-column stack (list <-> reader).
    S,
}

impl ResponsiveBreakpoint {
    /// Classifies logical viewport width into `Xl / L / M / S`.
    pub fn from_viewport_width(width_px: f32) -> Self {
        if width_px >= 1440.0 {
            Self::Xl
        } else if width_px >= 1180.0 {
            Self::L
        } else if width_px >= 900.0 {
            Self::M
        } else {
            Self::S
        }
    }
}

/// Central action identifiers shared between GPUI and future Iced frontends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionId {
    CommandPalette,
    NewEmail,
    Reply,
    ReplyAll,
    Forward,
    Archive,
    Delete,
    ToggleStar,
    ToggleRead,
    NextMessage,
    PrevMessage,
    SearchList,
    SearchGlobal,
    TogglePlainHtml,
    ToggleSidebar,
    ToggleReadingPane,
    FocusNextRegion,
    FocusPrevRegion,
    OpenInNewTab,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    UiZoomIn,
    UiZoomOut,
    UiZoomReset,
    SwitchMailbox,
    SwitchCalendar,
    SwitchTasks,
    SwitchContacts,
}

/// Keyboard shortcut specification (`ui_design_plan_v1.1.md` §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShortcutSpec {
    pub action: ActionId,
    pub label: &'static str,
    pub default_key: &'static str,
    pub gmail_key: &'static str,
}

/// Canonical shortcut mapping defined in `mail-core`.
pub const DEFAULT_SHORTCUTS: &[ShortcutSpec] = &[
    ShortcutSpec { action: ActionId::CommandPalette, label: "Command Palette", default_key: "Ctrl+K", gmail_key: "Ctrl+K" },
    ShortcutSpec { action: ActionId::NewEmail, label: "New Email", default_key: "Ctrl+N", gmail_key: "c" },
    ShortcutSpec { action: ActionId::Reply, label: "Reply", default_key: "Ctrl+R", gmail_key: "r" },
    ShortcutSpec { action: ActionId::ReplyAll, label: "Reply All", default_key: "Ctrl+Shift+R", gmail_key: "a" },
    ShortcutSpec { action: ActionId::Forward, label: "Forward", default_key: "Ctrl+L", gmail_key: "f" },
    ShortcutSpec { action: ActionId::Archive, label: "Archive", default_key: "Ctrl+E", gmail_key: "e" },
    ShortcutSpec { action: ActionId::Delete, label: "Delete", default_key: "Delete", gmail_key: "#" },
    ShortcutSpec { action: ActionId::PrevMessage, label: "Previous Message", default_key: "Up", gmail_key: "k" },
    ShortcutSpec { action: ActionId::NextMessage, label: "Next Message", default_key: "Down", gmail_key: "j" },
    ShortcutSpec { action: ActionId::ToggleStar, label: "Toggle Star", default_key: "Ctrl+S", gmail_key: "s" },
    ShortcutSpec { action: ActionId::ToggleRead, label: "Toggle Read", default_key: "Ctrl+U", gmail_key: "Shift+U" },
    ShortcutSpec { action: ActionId::SearchList, label: "Search Mail", default_key: "Ctrl+F", gmail_key: "/" },
    ShortcutSpec { action: ActionId::SearchGlobal, label: "Global Search", default_key: "Ctrl+Shift+F", gmail_key: "/" },
    ShortcutSpec { action: ActionId::TogglePlainHtml, label: "Plain Text / HTML", default_key: "Ctrl+Shift+T", gmail_key: "Ctrl+Shift+T" },
    ShortcutSpec { action: ActionId::ToggleSidebar, label: "Toggle Sidebar", default_key: "Ctrl+B", gmail_key: "Ctrl+B" },
    ShortcutSpec { action: ActionId::ToggleReadingPane, label: "Cycle Reading Pane", default_key: "Ctrl+Shift+B", gmail_key: "Ctrl+Shift+B" },
    ShortcutSpec { action: ActionId::FocusNextRegion, label: "Focus Next Region", default_key: "F6", gmail_key: "F6" },
    ShortcutSpec { action: ActionId::FocusPrevRegion, label: "Focus Prev Region", default_key: "Shift+F6", gmail_key: "Shift+F6" },
    ShortcutSpec { action: ActionId::OpenInNewTab, label: "Open in New Tab", default_key: "Ctrl+Enter", gmail_key: "Ctrl+Enter" },
    ShortcutSpec { action: ActionId::ZoomIn, label: "Zoom In", default_key: "Ctrl+=", gmail_key: "Ctrl+=" },
    ShortcutSpec { action: ActionId::ZoomOut, label: "Zoom Out", default_key: "Ctrl+-", gmail_key: "Ctrl+-" },
    ShortcutSpec { action: ActionId::ZoomReset, label: "Reset Zoom", default_key: "Ctrl+0", gmail_key: "Ctrl+0" },
    ShortcutSpec { action: ActionId::UiZoomIn, label: "UI Zoom In", default_key: "Ctrl+Shift+=", gmail_key: "Ctrl+Shift+=" },
    ShortcutSpec { action: ActionId::UiZoomOut, label: "UI Zoom Out", default_key: "Ctrl+Shift+-", gmail_key: "Ctrl+Shift+-" },
    ShortcutSpec { action: ActionId::UiZoomReset, label: "Reset UI Zoom", default_key: "Ctrl+Shift+0", gmail_key: "Ctrl+Shift+0" },
    ShortcutSpec { action: ActionId::SwitchMailbox, label: "Switch to Mailbox", default_key: "Ctrl+1", gmail_key: "Ctrl+1" },
    ShortcutSpec { action: ActionId::SwitchCalendar, label: "Switch to Calendar", default_key: "Ctrl+2", gmail_key: "Ctrl+2" },
    ShortcutSpec { action: ActionId::SwitchTasks, label: "Switch to Tasks", default_key: "Ctrl+3", gmail_key: "Ctrl+3" },
    ShortcutSpec { action: ActionId::SwitchContacts, label: "Switch to Contacts", default_key: "Ctrl+4", gmail_key: "Ctrl+4" },
];

/// Finds the canonical shortcut specification for an action.
pub fn shortcut_for(action: ActionId) -> Option<&'static ShortcutSpec> {
    DEFAULT_SHORTCUTS.iter().find(|spec| spec.action == action)
}

/// Returns the user-visible shortcut text for `action` under the active `ShortcutScheme`.
pub fn shortcut_label_for(scheme: ShortcutScheme, action: ActionId) -> &'static str {
    shortcut_for(action)
        .map(|s| match scheme {
            ShortcutScheme::Default => s.default_key,
            ShortcutScheme::Gmail => s.gmail_key,
        })
        .unwrap_or("")
}

/// Maps key events (`ctrl`, `shift`, lowercase key name) to a central `ActionId`
/// according to the active `ShortcutScheme` (`Default` vs `Gmail` single-key mode).
pub fn resolve_shortcut_action(
    scheme: ShortcutScheme,
    ctrl: bool,
    shift: bool,
    key: &str,
) -> Option<ActionId> {
    let lower = key.to_ascii_lowercase();
    match (ctrl, shift, lower.as_str()) {
        (true, false, "k") => return Some(ActionId::CommandPalette),
        (true, true, "t") => return Some(ActionId::TogglePlainHtml),
        (true, false, "b") => return Some(ActionId::ToggleSidebar),
        (true, true, "b") => return Some(ActionId::ToggleReadingPane),
        (false, false, "f6") => return Some(ActionId::FocusNextRegion),
        (false, true, "f6") => return Some(ActionId::FocusPrevRegion),
        (true, false, "enter") => return Some(ActionId::OpenInNewTab),
        (true, true, "=") | (true, true, "+") => return Some(ActionId::UiZoomIn),
        (true, true, "-") | (true, true, "_") => return Some(ActionId::UiZoomOut),
        (true, true, "0") | (true, true, ")") => return Some(ActionId::UiZoomReset),
        (true, false, "=") | (true, false, "+") => return Some(ActionId::ZoomIn),
        (true, false, "-") => return Some(ActionId::ZoomOut),
        (true, false, "0") => return Some(ActionId::ZoomReset),
        (true, false, "1") => return Some(ActionId::SwitchMailbox),
        (true, false, "2") => return Some(ActionId::SwitchCalendar),
        (true, false, "3") => return Some(ActionId::SwitchTasks),
        (true, false, "4") => return Some(ActionId::SwitchContacts),
        _ => {}
    }

    match scheme {
        ShortcutScheme::Default => match (ctrl, shift, lower.as_str()) {
            (true, false, "n") => Some(ActionId::NewEmail),
            (true, false, "r") => Some(ActionId::Reply),
            (true, true, "r") => Some(ActionId::ReplyAll),
            (true, false, "l") => Some(ActionId::Forward),
            (true, false, "e") => Some(ActionId::Archive),
            (false, false, "delete") | (false, false, "backspace") => Some(ActionId::Delete),
            (false, false, "up") => Some(ActionId::PrevMessage),
            (false, false, "down") => Some(ActionId::NextMessage),
            (true, false, "s") => Some(ActionId::ToggleStar),
            (true, false, "u") => Some(ActionId::ToggleRead),
            (true, false, "f") => Some(ActionId::SearchList),
            (true, true, "f") => Some(ActionId::SearchGlobal),
            _ => None,
        },
        ShortcutScheme::Gmail => match (ctrl, shift, lower.as_str()) {
            (false, false, "c") => Some(ActionId::NewEmail),
            (false, false, "r") => Some(ActionId::Reply),
            (false, false, "a") => Some(ActionId::ReplyAll),
            (false, false, "f") => Some(ActionId::Forward),
            (false, false, "e") => Some(ActionId::Archive),
            (false, true, "3") | (false, false, "#") | (false, false, "delete") => {
                Some(ActionId::Delete)
            }
            (false, false, "k") | (false, false, "up") => Some(ActionId::PrevMessage),
            (false, false, "j") | (false, false, "down") => Some(ActionId::NextMessage),
            (false, false, "s") => Some(ActionId::ToggleStar),
            (false, true, "u") => Some(ActionId::ToggleRead),
            (false, false, "/") | (true, false, "f") => Some(ActionId::SearchList),
            (true, true, "f") => Some(ActionId::SearchGlobal),
            _ => None,
        },
    }
}

/// Capped message tab descriptor shared across GPUI and future Iced shells.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenMessageTab {
    pub message_id: String,
    pub title: String,
}

/// Maximum open message tabs shown in the title bar (`ui_design_plan_v1.1.md` §5.1).
pub const MAX_OPEN_MESSAGE_TABS: usize = 6;

/// Pushes a message tab with a localized fallback title when subject is empty.
pub fn push_capped_message_tab_localized(
    lang: UiLanguage,
    tabs: &mut Vec<OpenMessageTab>,
    message_id: &str,
    subject: &str,
) {
    if message_id.trim().is_empty() {
        return;
    }
    if tabs.iter().any(|t| t.message_id == message_id) {
        return;
    }
    if tabs.len() >= MAX_OPEN_MESSAGE_TABS {
        tabs.remove(0);
    }
    let clean_sub = subject.trim();
    let title = if clean_sub.is_empty() {
        tr(lang, "(no subject)", "（无主题）").to_owned()
    } else if clean_sub.chars().count() > 24 {
        let mut s: String = clean_sub.chars().take(23).collect();
        s.push('…');
        s
    } else {
        clean_sub.to_owned()
    };
    tabs.push(OpenMessageTab {
        message_id: message_id.to_owned(),
        title,
    });
}

/// Pushes a message tab if not already present, evicting the oldest beyond `MAX_OPEN_MESSAGE_TABS`.
pub fn push_capped_message_tab(tabs: &mut Vec<OpenMessageTab>, message_id: &str, subject: &str) {
    push_capped_message_tab_localized(UiLanguage::En, tabs, message_id, subject);
}

/// Converts a storage `AttachmentRecord` to IPC `AttachmentMeta`.
pub fn attachment_to_meta(att: AttachmentRecord) -> AttachmentMeta {
    AttachmentMeta {
        part_id: att.part_id,
        filename: att.filename,
        mime_type: att.mime_type,
        size_bytes: att.size_bytes,
        has_bidi_override: att.has_bidi_override,
        scan_state: att.scan_state,
        scan_engine: att.scan_engine,
        scan_detail: att.scan_detail,
    }
}

/// Converts a domain `MessageRecord` into a presentation `MessageRow`.
pub fn record_to_message_row(m: &MessageRecord) -> MessageRow {
    MessageRow {
        id: m.id.clone(),
        account_id: m.account_id.clone(),
        sender_name: m.sender_name.clone(),
        sender_address: m.sender_address.clone(),
        subject: m.subject.clone(),
        preview: m.preview.clone(),
        time_label: m.time_label.clone(),
        date_group: m.date_group.clone(),
        unread: m.unread,
        has_attachments: m.has_attachments,
        phishing_warning: m.phishing_warning,
        scan_state: m.scan_state,
    }
}

/// Computes 1–2 character initials deterministically with zero external lookups.
pub fn sender_avatar_initials(name: &str) -> String {
    let clean = name.trim();
    if clean.is_empty() {
        return "?".to_owned();
    }
    let primary = if !clean.contains(char::is_whitespace) && clean.contains('@') {
        clean.split('@').next().unwrap_or(clean)
    } else {
        clean
    };
    let words: Vec<&str> = primary
        .split(|c: char| c.is_whitespace() || matches!(c, '.' | '-' | '_'))
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() >= 2 {
        let a = words[0].chars().next().unwrap_or('?');
        let b = words[1].chars().next().unwrap_or('?');
        return format!("{}{}", a.to_uppercase(), b.to_uppercase());
    }
    let mut chars = primary.chars();
    match (chars.next(), chars.next()) {
        (Some(a), Some(b)) if a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric() => {
            format!("{}{}", a.to_uppercase(), b.to_uppercase())
        }
        (Some(a), _) => a.to_uppercase().to_string(),
        _ => "?".to_owned(),
    }
}

/// Computes logical reader rasterization width (`360..=1200` px) from current viewport,
/// breakpoint, active sidebar visibility, and reading pane placement.
pub fn compute_dynamic_reader_width_px(
    viewport_w: f32,
    bp: ResponsiveBreakpoint,
    sidebar_w: f32,
    list_w: f32,
    layout: ReadingPaneLayout,
    sidebar_shown: bool,
) -> u32 {
    let rail_w = f32::from(tokens::LAYOUT.activity_rail_width);
    let side_used =
        if matches!(bp, ResponsiveBreakpoint::Xl | ResponsiveBreakpoint::L) && sidebar_shown {
            sidebar_w
        } else {
            0.0
        };
    let pane_w = match (bp, layout) {
        (ResponsiveBreakpoint::S, _) => viewport_w - rail_w,
        (_, ReadingPaneLayout::Bottom | ReadingPaneLayout::Off) => {
            viewport_w - rail_w - side_used
        }
        (_, ReadingPaneLayout::Right) => viewport_w - rail_w - side_used - list_w,
    };
    (pane_w - 72.0).clamp(360.0, 1200.0).round() as u32
}

/// Extracts and safely truncates the raw RFC 5322 header section without HTML interpretation.
pub fn extract_rfc5322_header_block(raw_eml: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(raw_eml);
    let header_raw = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map(|(h, _)| h)
        .unwrap_or(&text);
    let mut sanitized: String = header_raw
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .take(max_chars)
        .collect();
    if header_raw.chars().count() > max_chars {
        sanitized.push_str("\n… [headers truncated]");
    }
    sanitized
}

/// Formats raw RFC 5322 source bytes safely for read-only monospace inspection.
pub fn format_raw_eml_preview(raw_eml: &[u8], max_bytes: usize) -> (String, bool) {
    let truncated = raw_eml.len() > max_bytes;
    let slice = if truncated {
        &raw_eml[..max_bytes]
    } else {
        raw_eml
    };
    let safe_text: String = String::from_utf8_lossy(slice)
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect();
    (safe_text, truncated)
}

/// Sanitizes suggested filenames before passing to OS save-file prompts.
pub fn sanitize_suggested_filename(raw_name: &str) -> String {
    let cleaned: String = raw_name
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '/' | '\\'
                    | '\0'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
            ) && !c.is_control()
        })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        "attachment.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Joins normalized Stage-2 worker `TextSpanBox` values inside an inclusive drag range.
pub fn extract_selected_text_boxes_text(
    boxes: &[TextSpanBox],
    range: Option<(usize, usize)>,
) -> String {
    let Some((a, b)) = range else {
        return String::new();
    };
    if boxes.is_empty() {
        return String::new();
    }
    let lo = a.min(b).min(boxes.len() - 1);
    let hi = a.max(b).min(boxes.len() - 1);
    boxes[lo..=hi]
        .iter()
        .map(|tb| tb.text.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Computes an inclusive Shift+click selection range over ordered message IDs.
pub fn compute_shift_selection_range(
    ordered_ids: &[String],
    anchor: Option<&str>,
    target_id: &str,
) -> HashSet<String> {
    let Some(target_pos) = ordered_ids.iter().position(|id| id == target_id) else {
        return HashSet::from([target_id.to_owned()]);
    };
    let anchor_pos = anchor
        .and_then(|anc| ordered_ids.iter().position(|id| id == anc))
        .unwrap_or(target_pos);
    let lo = anchor_pos.min(target_pos);
    let hi = anchor_pos.max(target_pos);
    ordered_ids[lo..=hi].iter().cloned().collect()
}

/// Localized drag-and-drop policy validator.
pub fn can_drop_messages_to_folder_localized(
    lang: UiLanguage,
    drag_account_ids: &[String],
    target_folder: &FolderRecord,
) -> Result<(), &'static str> {
    if drag_account_ids.is_empty() {
        return Err(tr(
            lang,
            "No dragged messages selected.",
            "未选中要拖拽的邮件。",
        ));
    }
    let first = &drag_account_ids[0];
    if drag_account_ids.iter().any(|aid| aid != first) {
        return Err(tr(
            lang,
            "Cross-account batch drop is disabled by policy.",
            "安全策略禁止跨账户批量拖拽。",
        ));
    }
    if target_folder.id.contains(':') && first != &target_folder.account_id {
        return Err(tr(
            lang,
            "Cross-account folder drop is disabled by policy.",
            "安全策略禁止跨账户移动到其他账户文件夹。",
        ));
    }
    Ok(())
}

/// Validates same-account drag-and-drop policy onto `target_folder`.
pub fn can_drop_messages_to_folder(
    drag_account_ids: &[String],
    target_folder: &FolderRecord,
) -> Result<(), &'static str> {
    can_drop_messages_to_folder_localized(UiLanguage::En, drag_account_ids, target_folder)
}

/// Parses a JSON array of tag strings (e.g. `["Work","Urgent"]`) without extra dependencies.
pub fn parse_message_tags_json(tags_json: &str) -> Vec<String> {
    let trimmed = tags_json.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut chars = trimmed[1..trimmed.len() - 1].chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut item = String::new();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => break,
                '\\' => match chars.next() {
                    Some('"') => item.push('"'),
                    Some('\\') => item.push('\\'),
                    Some('/') => item.push('/'),
                    Some('n') => item.push('\n'),
                    Some('r') => item.push('\r'),
                    Some('t') => item.push('\t'),
                    Some('u') => {
                        let hex: String = (0..4).filter_map(|_| chars.next()).collect();
                        if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                            if let Some(decoded) = char::from_u32(cp) {
                                item.push(decoded);
                            }
                        }
                    }
                    Some(other) => item.push(other),
                    None => break,
                },
                other => item.push(other),
            }
        }
        let t = item.trim();
        if !t.is_empty() {
            out.push(t.to_owned());
        }
    }
    out
}

/// Aggregates unique non-empty tags across messages in deterministic alphabetical order.
pub fn collect_sidebar_tags(messages: &[MessageRecord]) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for msg in messages {
        for tag in parse_message_tags_json(&msg.tags_json) {
            *counts.entry(tag).or_insert(0) += 1;
        }
    }
    counts.into_iter().collect()
}

/// Restricted Markdown formatting toolbar actions (`ui_design_plan_v1.1.md` §5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkdownFormatAction {
    Bold,
    Italic,
    Code,
    Quote,
    BulletList,
    Link,
}

/// Appends a Restricted Markdown formatting snippet cleanly to an existing draft body.
pub fn append_markdown_snippet(body: &str, action: MarkdownFormatAction) -> String {
    let snippet = match action {
        MarkdownFormatAction::Bold => "**bold text**",
        MarkdownFormatAction::Italic => "*italic text*",
        MarkdownFormatAction::Code => "`code`",
        MarkdownFormatAction::Quote => "> quoted line",
        MarkdownFormatAction::BulletList => "- list item",
        MarkdownFormatAction::Link => "[link text](https://)",
    };
    if body.is_empty() {
        return snippet.to_owned();
    }
    let needs_newline = matches!(
        action,
        MarkdownFormatAction::Quote | MarkdownFormatAction::BulletList
    );
    let mut out = body.to_owned();
    if needs_newline {
        if !out.ends_with('\n') {
            out.push('\n');
        }
    } else if !out.ends_with(char::is_whitespace) {
        out.push(' ');
    }
    out.push_str(snippet);
    out
}

const OTP_EN_KEYWORDS: &[&str] = &[
    "verification code",
    "confirmation code",
    "security code",
    "one-time code",
    "one time code",
    "one-time password",
    "one time password",
    "login code",
    "sign-in code",
    "sign in code",
    "access code",
    "verify code",
    "passcode",
    "auth code",
    "2fa code",
    "pin code",
    "otp",
];

const OTP_CJK_KEYWORDS: &[&str] = &[
    // Simplified Chinese
    "验证码",
    "校验码",
    "动态密码",
    "动态码",
    "确认码",
    "登录码",
    "安全码",
    "认证码",
    // Traditional Chinese
    "驗證碼",
    "校驗碼",
    "動態密碼",
    "動態碼",
    "確認碼",
    "登入碼",
    "安全碼",
    "認證碼",
    // Japanese & Korean
    "認証コード",
    "確認コード",
    "ワンタイムパスワード",
    "인증번호",
    "인증코드",
    "보안코드",
];

/// Local-only verification/OTP code extractor (`ui_design_plan_v1.1.md` §15 #3).
/// Requires explicit verification context keywords nearby to avoid false positives on years or amounts.
pub fn extract_verification_code(plain_text: &str) -> Option<String> {
    const MAX_OTP_SCAN_BYTES: usize = 16 * 1024;
    let bounded = if plain_text.len() > MAX_OTP_SCAN_BYTES {
        let mut cut = MAX_OTP_SCAN_BYTES;
        while cut > 0 && !plain_text.is_char_boundary(cut) {
            cut -= 1;
        }
        &plain_text[..cut]
    } else {
        plain_text
    };
    let lines: Vec<&str> = bounded.lines().collect();
    for (idx, raw_line) in lines.iter().enumerate() {
        let lower_line = raw_line.to_ascii_lowercase();
        let has_kw = OTP_EN_KEYWORDS
            .iter()
            .any(|k| find_en_keyword_pos(&lower_line, k).is_some())
            || OTP_CJK_KEYWORDS.iter().any(|k| raw_line.contains(k));
        if !has_kw {
            continue;
        }
        let (same_line_head, same_line_tail) = split_around_keyword(raw_line);
        if let Some(code) = find_otp_token_in_segment(same_line_tail) {
            return Some(code);
        }
        if let Some(code) = find_otp_token_in_segment(same_line_head) {
            return Some(code);
        }
        for next_line in lines
            .iter()
            .skip(idx + 1)
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .take(2)
        {
            if let Some(code) = find_otp_token_in_segment(next_line) {
                return Some(code);
            }
        }
    }
    None
}

fn find_en_keyword_pos(haystack_lower: &str, kw: &str) -> Option<usize> {
    let mut from = 0usize;
    let need_boundary = kw == "otp";
    while let Some(rel) = haystack_lower[from..].find(kw) {
        let pos = from + rel;
        if !need_boundary {
            return Some(pos);
        }
        let before_ok = pos == 0 || !haystack_lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let end = pos + kw.len();
        let after_ok = end >= haystack_lower.len()
            || !haystack_lower.as_bytes()[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return Some(pos);
        }
        from = end;
    }
    None
}

fn split_around_keyword(line: &str) -> (&str, &str) {
    for kw in OTP_CJK_KEYWORDS {
        if let Some(pos) = line.find(kw) {
            return (&line[..pos], &line[pos + kw.len()..]);
        }
    }
    let lower = line.to_ascii_lowercase();
    for kw in OTP_EN_KEYWORDS {
        if let Some(pos) = find_en_keyword_pos(&lower, kw) {
            return (&line[..pos], &line[pos + kw.len()..]);
        }
    }
    ("", line)
}

fn find_otp_token_in_segment(segment: &str) -> Option<String> {
    if segment.to_ascii_lowercase().contains("http://")
        || segment.to_ascii_lowercase().contains("https://")
    {
        return None;
    }
    for raw_tok in segment.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ':' | '：'
                    | ','
                    | '，'
                    | '.'
                    | '。'
                    | '('
                    | ')'
                    | '（'
                    | '）'
                    | '['
                    | ']'
                    | '【'
                    | '】'
                    | '"'
                    | '\''
                    | '`'
                    | '!'
                    | '！'
            )
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let candidate: String = if tok.len() == 7 && tok.as_bytes()[3] == b'-' {
            tok.replace('-', "")
        } else {
            tok.to_owned()
        };
        let len = candidate.len();
        if !(4..=8).contains(&len) {
            continue;
        }
        if !candidate.bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        if !candidate.bytes().any(|b| b.is_ascii_digit()) {
            continue;
        }
        if candidate.bytes().all(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        return Some(candidate);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::tokens::{self, DARK_THEME, HIGH_CONTRAST_THEME, LIGHT_THEME};
    use super::*;

    const AA_TEXT_MIN: f64 = 4.5;
    const AA_UI_MIN: f64 = 3.0;

    #[test]
    fn primary_text_and_status_colors_meet_aa_on_reader_surface() {
        for (label, theme) in [
            ("light", &LIGHT_THEME),
            ("dark", &DARK_THEME),
            ("high_contrast", &HIGH_CONTRAST_THEME),
        ] {
            for (bg_name, bg) in [
                ("chrome", theme.surface.chrome),
                ("sidebar", theme.surface.sidebar),
                ("list", theme.surface.list),
                ("reader", theme.surface.reader),
                ("raised", theme.surface.raised),
            ] {
                for (fg_name, fg) in [
                    ("primary", theme.text.primary),
                    ("secondary", theme.text.secondary),
                    ("tertiary", theme.text.tertiary),
                ] {
                    let ratio = wcag_contrast_ratio(fg, bg);
                    assert!(
                        ratio >= AA_TEXT_MIN,
                        "{label}.text.{fg_name} on {bg_name} contrast {ratio:.2} < {AA_TEXT_MIN}"
                    );
                }
            }

            let btn_ratio = wcag_contrast_ratio(theme.text.on_accent, theme.accent.default);
            assert!(
                btn_ratio >= AA_TEXT_MIN,
                "{label}.text.on_accent on accent.default contrast {btn_ratio:.2} < {AA_TEXT_MIN}"
            );
            let hover_ratio = wcag_contrast_ratio(theme.text.on_accent, theme.accent.hover);
            assert!(
                hover_ratio >= AA_TEXT_MIN,
                "{label}.text.on_accent on accent.hover contrast {hover_ratio:.2} < {AA_TEXT_MIN}"
            );

            let border_ratio = wcag_contrast_ratio(theme.border.strong, theme.surface.raised);
            assert!(
                border_ratio >= AA_UI_MIN,
                "{label}.border.strong on raised contrast {border_ratio:.2} < {AA_UI_MIN}"
            );

            for (st_name, color) in [
                ("success", theme.status.success),
                ("neutral", theme.status.neutral),
                ("warning", theme.status.warning),
                ("danger", theme.status.danger),
                ("privacy", theme.status.privacy),
                ("info", theme.status.info),
            ] {
                let ratio = wcag_contrast_ratio(color, theme.surface.reader);
                assert!(
                    ratio >= AA_TEXT_MIN,
                    "{label}.status.{st_name} on reader contrast {ratio:.2} < {AA_TEXT_MIN}"
                );
            }
        }

        let hc_primary_ratio =
            wcag_contrast_ratio(HIGH_CONTRAST_THEME.text.primary, HIGH_CONTRAST_THEME.surface.reader);
        assert!(hc_primary_ratio >= 7.0, "high_contrast AAA check failed: {hc_primary_ratio:.2}");
    }

    #[test]
    fn radius_scale_derives_exact_plan_ratios() {
        let r = tokens::RadiusScale::from_base(tokens::RADIUS_BASE_DEFAULT);
        assert!((r.sm - 4.0).abs() < 1e-4);
        assert!((r.md - 6.0).abs() < 1e-4);
        assert!((r.lg - 10.0).abs() < 1e-4);
        assert!((r.xl - 14.0).abs() < 1e-4);
    }

    #[test]
    fn cjk_fallback_order_and_palettes_match_plan() {
        assert_eq!(tokens::CJK_FALLBACK_ORDER, ["zh-CN", "zh-HK", "zh-TW", "ja", "ko"]);
        assert_eq!(tokens::ACCOUNT_PALETTE.len(), 12);
        assert_eq!(tokens::FOLDER_PALETTE.len(), 7);
        assert_eq!(tokens::LAYOUT.tile_size_px, 512);
    }

    #[test]
    fn default_shortcuts_are_unique_and_resolvable() {
        for spec in DEFAULT_SHORTCUTS {
            assert_eq!(shortcut_for(spec.action), Some(spec));
        }
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Default, true, false, "n"),
            Some(ActionId::NewEmail)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Gmail, false, false, "c"),
            Some(ActionId::NewEmail)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Gmail, false, false, "j"),
            Some(ActionId::NextMessage)
        );
        assert_eq!(shortcut_label_for(ShortcutScheme::Gmail, ActionId::Reply), "r");
        assert_eq!(MessageDensity::Comfortable.row_height_px(), 84);
        assert_eq!(MessageDensity::Compact.row_height_px(), 60);
        assert_eq!(MessageDensity::List.row_height_px(), 34);
    }

    #[test]
    fn responsive_breakpoints_and_ui_zoom_shortcuts_match_plan() {
        assert_eq!(
            ResponsiveBreakpoint::from_viewport_width(1440.0),
            ResponsiveBreakpoint::Xl
        );
        assert_eq!(
            ResponsiveBreakpoint::from_viewport_width(1439.9),
            ResponsiveBreakpoint::L
        );
        assert_eq!(
            ResponsiveBreakpoint::from_viewport_width(1180.0),
            ResponsiveBreakpoint::L
        );
        assert_eq!(
            ResponsiveBreakpoint::from_viewport_width(1179.9),
            ResponsiveBreakpoint::M
        );
        assert_eq!(
            ResponsiveBreakpoint::from_viewport_width(900.0),
            ResponsiveBreakpoint::M
        );
        assert_eq!(
            ResponsiveBreakpoint::from_viewport_width(899.9),
            ResponsiveBreakpoint::S
        );
        assert_eq!(
            ResponsiveBreakpoint::from_viewport_width(720.0),
            ResponsiveBreakpoint::S
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Default, true, true, "b"),
            Some(ActionId::ToggleReadingPane)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Default, true, true, "="),
            Some(ActionId::UiZoomIn)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Default, true, true, "_"),
            Some(ActionId::UiZoomOut)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Default, true, true, "0"),
            Some(ActionId::UiZoomReset)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Default, false, false, "f6"),
            Some(ActionId::FocusNextRegion)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Gmail, false, true, "f6"),
            Some(ActionId::FocusPrevRegion)
        );
        assert_eq!(
            resolve_shortcut_action(ShortcutScheme::Default, true, false, "enter"),
            Some(ActionId::OpenInNewTab)
        );
        assert_eq!(crate::domain::clamp_sidebar_width_px(120), 200);
        assert_eq!(crate::domain::clamp_sidebar_width_px(500), 320);
        assert_eq!(crate::domain::clamp_list_width_px(200), 300);
        assert_eq!(crate::domain::clamp_list_width_px(600), 480);
        assert_eq!(crate::domain::step_ui_zoom_percent(100, 1), 110);
        assert_eq!(crate::domain::step_ui_zoom_percent(100, -1), 90);
        assert_eq!(crate::domain::step_ui_zoom_percent(150, 1), 150);
    }

    #[test]
    fn app_settings_legacy_json_deserializes_with_layout_defaults() {
        let legacy = r#"{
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
        let parsed: crate::domain::AppSettingsRecord = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.sidebar_width_px, 248);
        assert_eq!(parsed.list_width_px, 360);
        assert_eq!(
            parsed.reading_pane_layout,
            crate::domain::ReadingPaneLayout::Right
        );
        assert_eq!(parsed.ui_zoom_percent, 100);
        assert_eq!(parsed.window_width_px, 1280);
        assert_eq!(parsed.window_height_px, 820);
        assert!(!parsed.use_system_titlebar);
        assert!(!parsed.extract_verification_codes);
    }

    #[test]
    fn shared_presentation_helpers_and_verification_code_extraction_work() {
        use crate::ipc::{NormalizedRect, TextSpanBox};

        let mut tabs = Vec::new();
        for i in 1..=8 {
            push_capped_message_tab(&mut tabs, &format!("msg-{i}"), &format!("Subject {i}"));
        }
        assert_eq!(tabs.len(), MAX_OPEN_MESSAGE_TABS);
        assert_eq!(tabs[0].message_id, "msg-3");
        assert_eq!(tabs[5].message_id, "msg-8");

        assert_eq!(sender_avatar_initials("Elena Vance"), "EV");
        assert_eq!(sender_avatar_initials("Cloudflare"), "CL");
        assert_eq!(sender_avatar_initials("ops@flectar.dev"), "OP");
        assert_eq!(sender_avatar_initials("张伟"), "张");
        assert_eq!(sender_avatar_initials(""), "?");

        assert_eq!(
            compute_dynamic_reader_width_px(
                1600.0,
                ResponsiveBreakpoint::Xl,
                248.0,
                360.0,
                ReadingPaneLayout::Right,
                true,
            ),
            868
        );
        assert_eq!(
            compute_dynamic_reader_width_px(
                720.0,
                ResponsiveBreakpoint::S,
                248.0,
                360.0,
                ReadingPaneLayout::Right,
                true,
            ),
            596
        );

        let boxes = vec![
            TextSpanBox {
                bounds: NormalizedRect { x: 0.0, y: 0.0, width: 0.2, height: 0.05 },
                text: "Hello".to_owned(),
            },
            TextSpanBox {
                bounds: NormalizedRect { x: 0.2, y: 0.0, width: 0.2, height: 0.05 },
                text: "Tmail".to_owned(),
            },
        ];
        assert_eq!(extract_selected_text_boxes_text(&boxes, Some((1, 0))), "Hello Tmail");

        let scoped_archive = FolderRecord {
            id: "work:archive".to_owned(),
            account_id: "work".to_owned(),
            remote_name: "Archive".to_owned(),
            label: "Archive".to_owned(),
            kind: FolderKind::Archive,
            uid_validity: 1,
            uid_next: 1,
            highest_modseq: 1,
            unread_count: 0,
            total_count: 0,
        };
        assert!(can_drop_messages_to_folder(&["work".to_owned()], &scoped_archive).is_ok());
        assert!(can_drop_messages_to_folder(&["personal".to_owned()], &scoped_archive).is_err());

        assert_eq!(
            parse_message_tags_json(r#"["Reports", "Urgent\\2026"]"#),
            vec!["Reports", "Urgent\\2026"]
        );
        assert_eq!(
            append_markdown_snippet("Hello", MarkdownFormatAction::Bold),
            "Hello **bold text**"
        );
        assert_eq!(
            extract_verification_code("您的登录验证码：849201，请在5分钟内使用。"),
            Some("849201".to_owned())
        );
        assert_eq!(
            extract_verification_code("Your GitHub verification code is 482-915."),
            Some("482915".to_owned())
        );
        assert_eq!(
            extract_verification_code("驗證碼: 568686, 20分鐘內有效"),
            Some("568686".to_owned())
        );
        assert_eq!(
            extract_verification_code("[M-Team - TP] 驗證碼 568686"),
            Some("568686".to_owned())
        );
        assert_eq!(
            extract_verification_code("739201 是您的登入驗證碼"),
            Some("739201".to_owned())
        );
        assert_eq!(extract_verification_code("footprint size 123456 bytes"), None);
        assert_eq!(extract_verification_code("hotpot table 654321 ready"), None);
        assert_eq!(
            extract_verification_code("Your OTP is 482910"),
            Some("482910".to_owned())
        );
        let huge = format!("{}\nOTP: 999888", "a".repeat(20_000));
        assert_eq!(extract_verification_code(&huge), None);
        assert_eq!(
            extract_verification_code("Invoice 2026 total is $4999.00 on https://example.com/123456"),
            None
        );

        let (_, zh_unscanned) =
            scan_badge_display_localized(UiLanguage::ZhCn, ScanState::Unscanned, None, None);
        assert!(zh_unscanned.contains("未扫描"));
        assert!(!zh_unscanned.contains("安全"));
        assert_eq!(
            shortcut_name_localized(UiLanguage::ZhCn, ActionId::CommandPalette),
            "命令面板"
        );
        let with_sig = compose_body_with_signature("Hello", "Alice\nSecurity Team");
        assert_eq!(with_sig, "Hello\n\n-- \nAlice\nSecurity Team");
        assert_eq!(
            compose_body_with_signature(&with_sig, "Alice\nSecurity Team"),
            with_sig
        );
    }

    #[test]
    fn pim_calendar_grid_and_recurrence_expansion_work() {
        let grid = month_grid_days(2026, 12);
        assert_eq!(grid.len(), 42);
        let in_dec = grid.iter().filter(|c| c.in_current_month).count();
        assert_eq!(in_dec, 31);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 2), 28);

        let (y, m, d, hh, mm, ss) = epoch_ms_to_ymd_hms(ymd_hms_to_epoch_ms(2026, 12, 21, 9, 30, 0, 0));
        assert_eq!((y, m, d, hh, mm, ss), (2026, 12, 21, 9, 30, 0));

        let parsed = parse_local_date_time_offset("2026-12-21", "14:30", 8 * 3600).unwrap();
        assert_eq!(format_ymd_hm_offset(parsed, 8 * 3600), "2026-12-21 14:30");

        let ev = crate::domain::CalendarEventRecord {
            id: "e1".to_owned(),
            account_id: None,
            title: "Weekly Sync".to_owned(),
            location: String::new(),
            description: String::new(),
            start_epoch_ms: ymd_hms_to_epoch_ms(2026, 12, 1, 10, 0, 0, 0),
            end_epoch_ms: ymd_hms_to_epoch_ms(2026, 12, 1, 11, 0, 0, 0),
            all_day: false,
            color_index: 0,
            recurrence: crate::domain::RecurrenceKind::Weekly,
            reminder_minutes: Some(15),
            reminder_fired_at_ms: None,
            source_message_id: None,
            ics_uid: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        let r0 = ymd_hms_to_epoch_ms(2026, 12, 1, 0, 0, 0, 0);
        let r1 = ymd_hms_to_epoch_ms(2026, 12, 31, 23, 59, 59, 0);
        let occ = expand_event_occurrences_in_range(&ev, r0, r1, 0);
        assert_eq!(occ.len(), 5);
        assert_eq!(occ[0].start_ms, ev.start_epoch_ms);
        assert_eq!(
            epoch_ms_to_ymd_hms(occ[4].start_ms).2,
            29
        );
    }
}

/// Localized label for `TaskStatus`.
pub const fn task_status_label(lang: UiLanguage, st: crate::domain::TaskStatus) -> &'static str {
    match st {
        crate::domain::TaskStatus::Todo => tr(lang, "To Do", "待办"),
        crate::domain::TaskStatus::InProgress => tr(lang, "In Progress", "进行中"),
        crate::domain::TaskStatus::Done => tr(lang, "Done", "已完成"),
    }
}

/// Localized label for `TaskPriority`.
pub const fn task_priority_label(lang: UiLanguage, p: crate::domain::TaskPriority) -> &'static str {
    match p {
        crate::domain::TaskPriority::Low => tr(lang, "Low", "低"),
        crate::domain::TaskPriority::Medium => tr(lang, "Medium", "中"),
        crate::domain::TaskPriority::High => tr(lang, "High", "高"),
    }
}

/// Localized label for `RecurrenceKind`.
pub const fn recurrence_label(lang: UiLanguage, r: crate::domain::RecurrenceKind) -> &'static str {
    match r {
        crate::domain::RecurrenceKind::None => tr(lang, "Does not repeat", "不重复"),
        crate::domain::RecurrenceKind::Daily => tr(lang, "Daily", "每天"),
        crate::domain::RecurrenceKind::Weekly => tr(lang, "Weekly", "每周"),
        crate::domain::RecurrenceKind::Monthly => tr(lang, "Monthly", "每月"),
        crate::domain::RecurrenceKind::Yearly => tr(lang, "Yearly", "每年"),
    }
}

/// Localized label for `TaskFilter`.
pub const fn task_filter_label(lang: UiLanguage, f: crate::domain::TaskFilter) -> &'static str {
    match f {
        crate::domain::TaskFilter::AllOpen => tr(lang, "All Open", "全部待办"),
        crate::domain::TaskFilter::Today => tr(lang, "Today", "今日到期"),
        crate::domain::TaskFilter::Upcoming => tr(lang, "Upcoming", "即将到期"),
        crate::domain::TaskFilter::Overdue => tr(lang, "Overdue", "已逾期"),
        crate::domain::TaskFilter::HighPriority => tr(lang, "High Priority", "高优先级"),
        crate::domain::TaskFilter::Completed => tr(lang, "Completed", "已完成"),
    }
}

/// Single day cell inside a 6x7 (42-cell) Gregorian month grid (Monday first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarGridCell {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub in_current_month: bool,
}

/// Expanded calendar event instance within a queried display range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarOccurrence {
    pub event_id: String,
    pub start_ms: i64,
    pub end_ms: i64,
}

/// Returns whether Gregorian `year` is a leap year.
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Returns number of days in Gregorian `(year, month)`.
pub const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
pub fn days_from_civil_ymd(year: i32, month: u32, day: u32) -> i64 {
    let y = year as i64 - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let m_adj = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm returning `(year, month, day)`.
pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u32, d as u32)
}

/// Converts a local `(year, month, day, hour, min, sec)` with `tz_offset_secs` into UTC epoch ms.
pub fn ymd_hms_to_epoch_ms(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
    tz_offset_secs: i64,
) -> i64 {
    let days = days_from_civil_ymd(year, month, day);
    let local_secs = days
        .saturating_mul(86_400)
        .saturating_add(hour as i64 * 3_600)
        .saturating_add(min as i64 * 60)
        .saturating_add(sec as i64);
    local_secs.saturating_sub(tz_offset_secs).saturating_mul(1_000)
}

/// Converts a UTC epoch ms timestamp into `(year, month, day, hour, min, sec)` in `tz_offset_secs`.
pub fn epoch_ms_to_ymd_hms_offset(epoch_ms: i64, tz_offset_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let local_secs = epoch_ms.div_euclid(1_000).saturating_add(tz_offset_secs);
    let days = local_secs.div_euclid(86_400);
    let sod = local_secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    (y, m, d, sod / 3_600, (sod % 3_600) / 60, sod % 60)
}

/// Converts UTC epoch ms into UTC `(year, month, day, hour, min, sec)`.
pub fn epoch_ms_to_ymd_hms(epoch_ms: i64) -> (i32, u32, u32, u32, u32, u32) {
    epoch_ms_to_ymd_hms_offset(epoch_ms, 0)
}

/// Returns `(year, month)` shifted by `delta_months`.
pub fn add_months(year: i32, month: u32, delta_months: i32) -> (i32, u32) {
    let total = (year as i64) * 12 + (month as i64 - 1) + delta_months as i64;
    let ny = total.div_euclid(12) as i32;
    let nm = (total.rem_euclid(12) + 1) as u32;
    (ny, nm)
}

/// Builds a 42-cell (6x7, Monday-first) month grid covering `(year, month)`.
pub fn month_grid_days(year: i32, month: u32) -> Vec<CalendarGridCell> {
    let first_day_num = days_from_civil_ymd(year, month, 1);
    // 1970-01-01 was Thursday (index 3 when Monday = 0).
    let weekday_mon0 = (first_day_num + 3).rem_euclid(7);
    let start_day = first_day_num - weekday_mon0;
    let mut cells = Vec::with_capacity(42);
    for i in 0..42i64 {
        let (cy, cm, cd) = civil_from_days(start_day + i);
        cells.push(CalendarGridCell {
            year: cy,
            month: cm,
            day: cd,
            in_current_month: cy == year && cm == month,
        });
    }
    cells
}

/// Returns `(start_ms, end_ms)` covering the full 42-cell grid for `(year, month)` in `tz_offset_secs`.
pub fn month_grid_epoch_range(year: i32, month: u32, tz_offset_secs: i64) -> (i64, i64) {
    let grid = month_grid_days(year, month);
    let first = grid[0];
    let last = grid[41];
    let start_ms = ymd_hms_to_epoch_ms(first.year, first.month, first.day, 0, 0, 0, tz_offset_secs);
    let end_ms = ymd_hms_to_epoch_ms(last.year, last.month, last.day, 23, 59, 59, tz_offset_secs) + 999;
    (start_ms, end_ms)
}

/// Parses `YYYY-MM-DD` strictly.
pub fn parse_ymd(raw: &str) -> Option<(i32, u32, u32)> {
    let parts: Vec<&str> = raw.trim().split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let y: i32 = parts[0].parse().ok()?;
    let m: u32 = parts[1].parse().ok()?;
    let d: u32 = parts[2].parse().ok()?;
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    if d < 1 || d > days_in_month(y, m) {
        return None;
    }
    Some((y, m, d))
}

/// Parses `HH:MM` strictly.
pub fn parse_hm(raw: &str) -> Option<(u32, u32)> {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    let h: u32 = parts[0].parse().ok()?;
    let m: u32 = parts[1].parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some((h, m))
}

/// Parses local date `YYYY-MM-DD` and time `HH:MM` into UTC epoch milliseconds.
pub fn parse_local_date_time_offset(date_str: &str, time_str: &str, tz_offset_secs: i64) -> Option<i64> {
    let (y, m, d) = parse_ymd(date_str)?;
    let (hh, mm) = if time_str.trim().is_empty() {
        (9, 0)
    } else {
        parse_hm(time_str)?
    };
    Some(ymd_hms_to_epoch_ms(y, m, d, hh, mm, 0, tz_offset_secs))
}

/// Formats UTC epoch ms as `YYYY-MM-DD` in `tz_offset_secs`.
pub fn format_ymd_offset(epoch_ms: i64, tz_offset_secs: i64) -> String {
    let (y, m, d, _, _, _) = epoch_ms_to_ymd_hms_offset(epoch_ms, tz_offset_secs);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Formats UTC epoch ms as `HH:MM` in `tz_offset_secs`.
pub fn format_hm_offset(epoch_ms: i64, tz_offset_secs: i64) -> String {
    let (_, _, _, hh, mm, _) = epoch_ms_to_ymd_hms_offset(epoch_ms, tz_offset_secs);
    format!("{hh:02}:{mm:02}")
}

/// Formats UTC epoch ms as `YYYY-MM-DD HH:MM` in `tz_offset_secs`.
pub fn format_ymd_hm_offset(epoch_ms: i64, tz_offset_secs: i64) -> String {
    let (y, m, d, hh, mm, _) = epoch_ms_to_ymd_hms_offset(epoch_ms, tz_offset_secs);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}")
}

/// Expands a single `CalendarEventRecord` into bounded occurrences overlapping `[range_start_ms, range_end_ms]`.
pub fn expand_event_occurrences_in_range(
    event: &crate::domain::CalendarEventRecord,
    range_start_ms: i64,
    range_end_ms: i64,
    tz_offset_secs: i64,
) -> Vec<CalendarOccurrence> {
    use crate::domain::RecurrenceKind;
    let duration_ms = event.end_epoch_ms.saturating_sub(event.start_epoch_ms).max(0);
    if event.recurrence == RecurrenceKind::None {
        return if event.end_epoch_ms >= range_start_ms && event.start_epoch_ms <= range_end_ms {
            vec![CalendarOccurrence {
                event_id: event.id.clone(),
                start_ms: event.start_epoch_ms,
                end_ms: event.end_epoch_ms,
            }]
        } else {
            Vec::new()
        };
    }

    let (base_y, base_m, base_d, base_h, base_min, base_s) =
        epoch_ms_to_ymd_hms_offset(event.start_epoch_ms, tz_offset_secs);
    let mut out = Vec::new();
    const MAX_ITERS: i64 = 400;
    match event.recurrence {
        RecurrenceKind::None => unreachable!(),
        RecurrenceKind::Daily | RecurrenceKind::Weekly => {
            let step_ms = if event.recurrence == RecurrenceKind::Daily {
                86_400_000i64
            } else {
                7 * 86_400_000i64
            };
            let first_k = if event.start_epoch_ms + duration_ms < range_start_ms {
                let diff = range_start_ms - (event.start_epoch_ms + duration_ms);
                diff.div_euclid(step_ms)
            } else {
                0
            };
            for step in 0..MAX_ITERS {
                let occ_start = event.start_epoch_ms.saturating_add((first_k + step).saturating_mul(step_ms));
                if occ_start > range_end_ms {
                    break;
                }
                let occ_end = occ_start.saturating_add(duration_ms);
                if occ_end >= range_start_ms {
                    out.push(CalendarOccurrence {
                        event_id: event.id.clone(),
                        start_ms: occ_start,
                        end_ms: occ_end,
                    });
                }
            }
        }
        RecurrenceKind::Monthly => {
            let (ry, rm, _, _, _, _) = epoch_ms_to_ymd_hms_offset(range_start_ms, tz_offset_secs);
            let start_delta = ((ry as i64 - base_y as i64) * 12 + (rm as i64 - base_m as i64) - 1).max(0) as i32;
            for step in 0..24i32 {
                let (ny, nm) = add_months(base_y, base_m, start_delta + step);
                let nd = base_d.min(days_in_month(ny, nm));
                let occ_start = ymd_hms_to_epoch_ms(ny, nm, nd, base_h, base_min, base_s, tz_offset_secs);
                if occ_start > range_end_ms {
                    break;
                }
                let occ_end = occ_start.saturating_add(duration_ms);
                if occ_end >= range_start_ms {
                    out.push(CalendarOccurrence {
                        event_id: event.id.clone(),
                        start_ms: occ_start,
                        end_ms: occ_end,
                    });
                }
            }
        }
        RecurrenceKind::Yearly => {
            let (ry, _, _, _, _, _) = epoch_ms_to_ymd_hms_offset(range_start_ms, tz_offset_secs);
            let first_y = ry.max(base_y);
            for offset in 0..5i32 {
                let ny = first_y + offset;
                let nd = base_d.min(days_in_month(ny, base_m));
                let occ_start = ymd_hms_to_epoch_ms(ny, base_m, nd, base_h, base_min, base_s, tz_offset_secs);
                if occ_start > range_end_ms {
                    break;
                }
                let occ_end = occ_start.saturating_add(duration_ms);
                if occ_end >= range_start_ms {
                    out.push(CalendarOccurrence {
                        event_id: event.id.clone(),
                        start_ms: occ_start,
                        end_ms: occ_end,
                    });
                }
            }
        }
    }
    out
}
