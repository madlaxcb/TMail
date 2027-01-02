//! Modular GPUI desktop shell (`TitleBar` 40px, `ActivityRail` 52px, responsive
//! `Sidebar` / `MessageList` / `Reader` with `Resizable` splitters, native `Input` /
//! `Textarea` controls, OS file dialogs, and dynamic viewport rasterization).

mod actions;
mod message_list;
mod overlays;
mod pim_actions;
mod reader_pane;
mod sidebar;
mod title_bar;
mod v25_settings;
mod v29_backup_storage;
mod virtual_mailbox;

use crate::account_wizard::{AccountWizardState, WizardInputHandles};
use crate::command_palette::CommandPaletteState;
use crate::composer::{ComposerInputHandles, ComposerState};
use crate::security_center::SecurityCenterState;
use crate::settings_view::render_settings_view;
use crate::theme::TmailPalette;
use crate::worker_client::{WorkerPdfPreviewResult, WorkerRenderResult, WorkerSupervisor};
use gpui::{
    AnyElement, App, AppContext, Context, Entity, FocusHandle, Focusable, InteractiveElement,
    IntoElement, ParentElement, Render, ScrollHandle, StatefulInteractiveElement, Styled,
    Subscription, UniformListScrollHandle, Window, WindowAppearance, div,
    prelude::FluentBuilder as _, px,
};
use gpui_component::Sizable as _;
use gpui_component::VirtualListScrollHandle;
use gpui_component::input::{InputEvent, InputState, TextareaState};
use gpui_component::resizable::{h_resizable, resizable_panel, v_resizable};
use mail_app_host::storage_bridge::{BulkSyncLiveSnapshot, LocalMailVault};
use mail_core::domain::{
    AccountIdentityRecord, AccountRecord, AppSettingsRecord, AuthMode, DraftRecord, FolderRecord,
    MailFilterActionKind, MailFilterRuleRecord, MessageRecord, PgpKeyRecord, QuarantineEntry,
    ReadingPaneLayout, RemoteWhitelistRule, SmimeCertRecord, SpamModelStats, SpamRuleKind,
    SpamRuleRecord, SyncCursorRecord, SyncFailureRecord, clamp_list_width_px,
    clamp_sidebar_width_px,
};
use mail_core::ipc::{AttachmentMeta, LinkHitTarget};
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::presentation::tokens::{ACCOUNT_PALETTE, CJK_FALLBACK_ORDER, LAYOUT};
use mail_core::presentation::{
    AccountSyncState, BadgeTone, MessageDensity, ResponsiveBreakpoint, tr,
};
use mail_core::{SandboxStatus, ScanState};
use mail_platform::SandboxCapabilities;
use mail_protocol::updater::UpdateManifestV1;
use mail_security::openpgp::DecryptedMailReport;
use mail_security::spam_filter::SpamAssessment;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(crate) type LockVaultCallback = Arc<dyn Fn(&mut App) + Send + Sync>;

pub(crate) const MAX_LOCAL_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
const MAX_RAW_HEADER_CHARS: usize = 12_000;
const MAX_RAW_EML_PREVIEW_BYTES: usize = 96 * 1024;

pub(crate) use mail_core::presentation::{
    OpenMessageTab, attachment_to_meta, can_drop_messages_to_folder, collect_sidebar_tags,
    compute_dynamic_reader_width_px, compute_shift_selection_range, extract_rfc5322_header_block,
    extract_selected_text_boxes_text, format_raw_eml_preview, push_capped_message_tab,
    record_to_message_row as record_to_row, sanitize_suggested_filename,
};
pub(crate) use mail_security::infer_local_attachment_mime;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveTab {
    Inbox,
    Composer,
    Calendar,
    Tasks,
    Contacts,
    SecurityCenter,
    Settings,
    Gallery,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuickFilter {
    All,
    Unread,
    Starred,
    Attachments,
    Contacts,
    Security,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmallViewportMode {
    List,
    Reader,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FocusRegion {
    Sidebar,
    MessageList,
    ReaderPane,
}

#[derive(Clone, Debug)]
pub(crate) struct DraggedMessages {
    pub account_ids: Vec<String>,
    pub message_ids: Vec<String>,
    pub label: String,
}

pub(crate) struct DragMessageBadge {
    pub label: String,
    pub palette: TmailPalette,
}

impl Render for DragMessageBadge {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(self.palette.sp(10.0))
            .py(self.palette.sp(6.0))
            .rounded(self.palette.r_md)
            .bg(self.palette.selected)
            .border_1()
            .border_color(self.palette.accent)
            .text_size(self.palette.sp(11.5))
            .text_color(self.palette.accent)
            .child(self.label.clone())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingAttachmentActionKind {
    SaveAs,
    ImportIcs,
    ImportVcf,
}

#[derive(Clone)]
pub(crate) struct PendingSaveConfirmation {
    pub attachment_id: String,
    pub message_id: String,
    pub part_id: String,
    pub filename: String,
    pub bytes: Vec<u8>,
    pub scan_state: ScanState,
    pub is_scanning: bool,
    pub action_kind: PendingAttachmentActionKind,
}

#[derive(Clone)]
pub(crate) struct AttachmentOpenCheckModalState {
    pub attachment_id: String,
    pub message_id: String,
    pub part_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub scan_engine: Option<String>,
    pub scan_state: ScanState,
    pub scan_detail: Option<String>,
    pub is_scanning: bool,
    pub decision_tone: BadgeTone,
    pub decision_title_en: String,
    pub decision_title_zh: String,
    pub decision_detail_en: String,
    pub decision_detail_zh: String,
    pub can_save: bool,
    pub can_scan: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RenderCacheKey {
    pub message_id: String,
    pub viewport_width_px: u32,
    pub scale_factor_milli: u32,
    pub dark_mode_adapt: bool,
    pub remote_images_fingerprint: u64,
}

pub(crate) const MAX_RENDER_CACHE_ENTRIES: usize = 24;
pub(crate) const MAX_RENDER_CACHE_BYTES: usize = 96 * 1024 * 1024;
pub(crate) const PRERENDER_NEW_MAIL_BATCH_LIMIT: usize = 8;

/// Bounded in-memory LRU cache of sandboxed worker render outputs (`Arc<RenderImage>` tiles)
/// so pre-rendered or recently viewed messages open instantaneously with zero re-rasterization.
#[derive(Default)]
pub(crate) struct RenderedMailCache {
    entries: std::collections::VecDeque<(RenderCacheKey, WorkerRenderResult, usize)>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl RenderedMailCache {
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: std::collections::VecDeque::new(),
            total_bytes: 0,
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1024 * 1024),
        }
    }

    fn estimate_bytes(res: &WorkerRenderResult) -> usize {
        res.tiles
            .iter()
            .map(|t| {
                (t.meta.width_px as usize)
                    .saturating_mul(t.meta.height_px as usize)
                    .saturating_mul(4)
            })
            .sum()
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn contains(&self, key: &RenderCacheKey) -> bool {
        self.entries.iter().any(|(k, _, _)| k == key)
    }

    pub(crate) fn get_mut(&mut self, key: &RenderCacheKey) -> Option<WorkerRenderResult> {
        let pos = self.entries.iter().position(|(k, _, _)| k == key)?;
        let item = self.entries.remove(pos)?;
        let cloned = item.1.clone();
        self.entries.push_back(item);
        Some(cloned)
    }

    pub(crate) fn insert(&mut self, key: RenderCacheKey, result: WorkerRenderResult) -> bool {
        if result.worker_error.is_some() || result.circuit_tripped {
            return false;
        }
        let bytes = Self::estimate_bytes(&result);
        if bytes > self.max_bytes {
            return false;
        }
        if let Some(pos) = self.entries.iter().position(|(k, _, _)| k == &key) {
            if let Some((_, _, old_bytes)) = self.entries.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
            }
        }
        self.entries.push_back((key, result, bytes));
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        while self.entries.len() > self.max_entries || self.total_bytes > self.max_bytes {
            if let Some((_, _, evicted_bytes)) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted_bytes);
            } else {
                break;
            }
        }
        true
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }
}

/// Main GPUI view hosting the 5-zone Tmail layout, SQLCipher search, and `--gallery`.
pub(crate) type CachedOtpEntry = ((String, usize, bool), Option<String>);

pub struct TmailShell {
    pub(crate) focus_handle: FocusHandle,
    pub(crate) is_dark: bool,
    pub(crate) system_is_dark: bool,
    pub(crate) active_tab: ActiveTab,
    pub(crate) show_sidebar: bool,
    pub(crate) small_pane_mode: SmallViewportMode,
    pub(crate) show_ledger_popover: bool,
    pub(crate) search_query: String,
    pub(crate) search_input: Entity<InputState>,
    pub(crate) folder_filter_query: String,
    pub(crate) folder_filter_input: Entity<InputState>,
    pub(crate) tags_expanded: bool,
    pub(crate) active_tag_filter: Option<String>,
    pub(crate) find_input: Entity<InputState>,
    pub(crate) cmd_palette_input: Entity<InputState>,
    pub(crate) update_url_input: Entity<InputState>,
    pub(crate) wizard_inputs: WizardInputHandles,
    pub(crate) compose_inputs: ComposerInputHandles,
    pub(crate) _subscriptions: Vec<Subscription>,
    pub(crate) monochrome_folder_icons: bool,
    pub(crate) wizard: AccountWizardState,
    pub(crate) pending_undo_outbound: Option<(String, String)>,
    pub(crate) vault: LocalMailVault,
    pub(crate) accounts: Vec<AccountRecord>,
    pub(crate) configured_endpoint_accounts: HashSet<String>,
    pub(crate) active_account_id: Option<String>,
    pub(crate) folders: Vec<FolderRecord>,
    pub(crate) active_folder_id: String,
    pub(crate) messages: Vec<MessageRecord>,
    pub(crate) active_attachments: Vec<AttachmentMeta>,
    pub(crate) ledger_entries: Vec<OutboundLedgerEntry>,
    pub(crate) ledger_total_count: u64,
    pub(crate) ledger_popover_scroll: ScrollHandle,
    pub(crate) selected_msg_id: String,
    pub(crate) density: MessageDensity,
    pub(crate) filter: QuickFilter,
    pub(crate) prefer_plain_text: bool,
    pub(crate) allow_remote_for_current: bool,
    pub(crate) resolved_remote_images: HashMap<String, String>,
    pub(crate) cached_remote_image_urls: HashSet<String>,
    pub(crate) remote_failed_reasons: HashMap<String, String>,
    pub(crate) auto_remote_attempted_msg_id: Option<String>,
    pub(crate) show_whitelist_popover: bool,
    pub(crate) show_remote_urls_popover: bool,
    pub(crate) show_account_switcher: bool,
    pub(crate) show_about_modal: bool,
    pub(crate) show_move_popover: bool,
    pub(crate) show_full_headers: bool,
    pub(crate) raw_source_modal: Option<(String, String, bool)>,
    pub(crate) pending_save_confirm: Option<PendingSaveConfirmation>,
    pub(crate) open_check_modal: Option<AttachmentOpenCheckModalState>,
    pub(crate) scanning_attachments: HashSet<String>,
    pub(crate) previewing_pdf_attachment: Option<String>,
    pub(crate) cached_otp: std::cell::RefCell<Option<CachedOtpEntry>>,
    pub(crate) message_list_limit: usize,
    pub(crate) pending_sync_compose_inputs: bool,
    pub(crate) pending_apply_theme_rem: bool,
    pub(crate) whitelist_rules: Vec<RemoteWhitelistRule>,
    pub(crate) quarantine_entries: Vec<QuarantineEntry>,
    pub(crate) security_center: SecurityCenterState,
    pub(crate) manual_dkim_note: Option<(BadgeTone, String)>,
    pub(crate) find_in_page_open: bool,
    pub(crate) find_in_page_query: String,
    pub(crate) find_match_idx: usize,
    pub(crate) selected_text_box_range: Option<(usize, usize)>,
    pub(crate) selecting_text_boxes: bool,
    pub(crate) confirm_link_target: Option<LinkHitTarget>,
    pub(crate) resize_debounce_gen: u64,
    pub(crate) bounds_debounce_gen: u64,
    pub(crate) persist_window_bounds: bool,
    pub(crate) zoom_milli: u32,
    pub(crate) last_reader_viewport_w: u32,
    pub(crate) known_contact_domains: HashSet<String>,
    pub(crate) hovered_link: Option<LinkHitTarget>,
    pub(crate) open_message_tabs: Vec<OpenMessageTab>,
    pub(crate) focus_region: FocusRegion,
    pub(crate) keyboard_focus_visible: bool,
    pub(crate) selected_msg_ids: HashSet<String>,
    pub(crate) selection_anchor_id: Option<String>,
    pub(crate) list_scroll_handle: VirtualListScrollHandle,
    pub(crate) ulist_scroll_handle: UniformListScrollHandle,
    pub(crate) vlist: virtual_mailbox::VirtualMailboxState,
    pub(crate) bulk_sync_snap: BulkSyncLiveSnapshot,
    pub(crate) bulk_sync_watcher_started: bool,
    pub(crate) sidebar_scroll_handle: ScrollHandle,
    pub(crate) reader_scroll_handle: ScrollHandle,
    pub(crate) settings_scroll_handle: ScrollHandle,
    pub(crate) supervisor: Arc<Mutex<WorkerSupervisor>>,
    pub(crate) latest_render: Option<WorkerRenderResult>,
    pub(crate) render_cache: RenderedMailCache,
    pub(crate) render_in_flight: bool,
    pub(crate) render_generation: u64,
    pub(crate) render_started_at: Option<Instant>,
    pub(crate) prerender_generation: u64,
    pub(crate) prerender_in_flight: bool,
    pub(crate) sync_in_flight: bool,
    pub(crate) backfill_in_flight: bool,
    pub(crate) server_search_in_flight: bool,
    pub(crate) server_matched_uids: Option<HashSet<u32>>,
    pub(crate) sandbox_caps: SandboxCapabilities,
    pub(crate) idle_generation: u64,
    pub(crate) idle_watch_generation: u64,
    pub(crate) oauth_cancel: Option<Arc<AtomicBool>>,
    pub(crate) settings: AppSettingsRecord,
    pub(crate) cli_high_contrast: bool,
    pub(crate) composer: Option<ComposerState>,
    pub(crate) saved_drafts: Vec<DraftRecord>,
    pub(crate) command_palette: CommandPaletteState,
    pub(crate) undo_action_toast: Option<(String, String, String, u64)>,
    pub(crate) action_toast_gen: u64,
    pub(crate) precache_note: Option<String>,
    pub(crate) update_checking: bool,
    pub(crate) update_downloading: bool,
    pub(crate) available_update: Option<UpdateManifestV1>,
    pub(crate) update_note: Option<String>,
    pub(crate) sync_cursors: Vec<SyncCursorRecord>,
    pub(crate) sync_failures: Vec<SyncFailureRecord>,
    pub(crate) pending_delete_account_id: Option<String>,
    pub(crate) collapsed_thread_roots: HashSet<String>,
    pub(crate) pgp_keys: Vec<PgpKeyRecord>,
    pub(crate) smime_certs: Vec<SmimeCertRecord>,
    pub(crate) spam_stats: SpamModelStats,
    pub(crate) spam_rules: Vec<SpamRuleRecord>,
    pub(crate) spam_rule_kind: SpamRuleKind,
    pub(crate) spam_rule_input: Entity<InputState>,
    pub(crate) tag_editor_open: bool,
    pub(crate) tag_input: Entity<InputState>,
    pub(crate) new_folder_open: bool,
    pub(crate) new_folder_input: Entity<InputState>,
    pub(crate) pending_delete_folder_id: Option<String>,
    pub(crate) pending_empty_folder_confirm: Option<String>,
    pub(crate) pending_perm_delete_ids: Option<Vec<String>>,
    pub(crate) on_lock_vault: Option<LockVaultCallback>,
    pub(crate) vault_pw_editor_open: bool,
    pub(crate) vault_pw_show: bool,
    pub(crate) vault_pw_busy: bool,
    pub(crate) vault_pw_note: Option<(BadgeTone, String)>,
    pub(crate) vault_cur_pw_input: Entity<InputState>,
    pub(crate) vault_new_pw_input: Entity<InputState>,
    pub(crate) vault_confirm_pw_input: Entity<InputState>,
    pub(crate) folder_sync_in_flight: bool,
    pub(crate) account_identities: HashMap<String, AccountIdentityRecord>,
    pub(crate) editing_identity_account_id: Option<String>,
    pub(crate) identity_aliases_input: Entity<InputState>,
    pub(crate) identity_sig_input: Entity<TextareaState>,
    pub(crate) identity_sig_enabled: bool,
    pub(crate) mail_filter_rules: Vec<MailFilterRuleRecord>,
    pub(crate) filter_name_input: Entity<InputState>,
    pub(crate) filter_from_input: Entity<InputState>,
    pub(crate) filter_subject_input: Entity<InputState>,
    pub(crate) filter_value_input: Entity<InputState>,
    pub(crate) filter_action_kind: MailFilterActionKind,
    pub(crate) filter_require_att: bool,
    pub(crate) pgp_key_note: Option<(BadgeTone, String)>,
    pub(crate) decrypted_pgp_report: Option<(String, DecryptedMailReport)>,
    pub(crate) active_pdf_preview: Option<(String, WorkerPdfPreviewResult)>,
    pub(crate) active_spam_assessment: Option<(String, SpamAssessment)>,
    pub(crate) proxy_host_input: Entity<InputState>,
    pub(crate) proxy_port_input: Entity<InputState>,
    pub(crate) proxy_user_input: Entity<InputState>,
    pub(crate) proxy_pass_input: Entity<InputState>,
    pub(crate) proxy_bypass_input: Entity<InputState>,
    pub(crate) dns_servers_input: Entity<InputState>,
    pub(crate) dns_dot_sni_input: Entity<InputState>,
    pub(crate) dns_bootstrap_input: Entity<InputState>,
    pub(crate) custom_av_cli_input: Entity<InputState>,
    pub(crate) clamav_busy: bool,
    pub(crate) clamav_note: Option<(BadgeTone, String)>,
    pub(crate) pending_av_cli_input_sync: Option<String>,
    pub(crate) last_taskbar_unread: Option<u32>,
    pub(crate) taskbar_badge_retries: u8,
    pub(crate) proxy_test_note: Option<(BadgeTone, String)>,
    pub(crate) dns_test_note: Option<(BadgeTone, String)>,
    pub(crate) import_folder_name_input: Entity<InputState>,
    pub(crate) tb_primary_pw_input: Entity<InputState>,
    pub(crate) tb_include_messages: bool,
    pub(crate) tb_detected_profiles:
        Vec<mail_protocol::thunderbird_import::ThunderbirdProfileCandidate>,
    pub(crate) import_in_flight: bool,
    pub(crate) import_note: Option<(BadgeTone, String)>,
    pub(crate) storage_stats: mail_app_host::storage_bridge::BlobStorageStats,
    pub(crate) settings_storage_loaded: bool,
    pub(crate) settings_storage_loading: bool,
    pub(crate) storage_migrating: bool,
    pub(crate) storage_migrate_pause: Arc<AtomicBool>,
    pub(crate) storage_gc_busy: bool,
    pub(crate) storage_note: Option<(BadgeTone, String)>,
    pub(crate) pim: pim_actions::PimShellState,
    pub(crate) v29: v29_backup_storage::V29BackupStorageState,
    pub(crate) status_note: String,
}

impl TmailShell {
    pub fn new(
        initial_gallery: bool,
        cli_high_contrast: bool,
        persist_window_bounds: bool,
        vault: LocalMailVault,
        on_lock_vault: Option<LockVaultCallback>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut settings = vault.load_settings();
        settings.sidebar_width_px = clamp_sidebar_width_px(settings.sidebar_width_px);
        settings.list_width_px = clamp_list_width_px(settings.list_width_px);

        // Instant startup critical path: read only lightweight metadata needed for frame 0.
        // Secondary tables, sender-domain backfill, AV/sandbox probes, Thunderbird discovery,
        // and the initial message page hydrate asynchronously right after the window opens.
        let saved_drafts = Vec::new();
        let accounts = vault.list_accounts().unwrap_or_default();
        let known_contact_domains = HashSet::new();
        let configured_endpoint_accounts: HashSet<String> = vault
            .list_configured_endpoint_account_ids()
            .into_iter()
            .collect();
        let folders = vault.list_folders(None).unwrap_or_default();
        let ledger_entries = Vec::new();
        let ledger_total_count = 0u64;
        let whitelist_rules = Vec::new();
        let quarantine_entries = Vec::new();
        let pgp_keys = Vec::new();
        let smime_certs = Vec::new();
        let spam_stats = mail_core::domain::SpamModelStats::default();
        let spam_rules = Vec::new();
        let sync_cursors = Vec::new();
        let sync_failures = Vec::new();
        let enterprise_policy = vault.enterprise_policy().clone();
        let security_center = SecurityCenterState::new_pending(enterprise_policy);
        let active_folder_id = "inbox".to_owned();
        let messages = Vec::new();
        let selected_msg_id = String::new();
        let active_attachments = Vec::new();
        let density = settings.message_density;
        let wizard = AccountWizardState::default();

        let search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Search SQLCipher FTS5 (Ctrl+F)..."));
        let folder_filter_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Filter folders or tags...")
        });
        let find_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Find in page (UI overlay · 0 tile re-rasters)...")
        });
        let cmd_palette_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Command Palette: type action, folder, account, or mail subject...")
        });
        let initial_manifest_url = settings.update_manifest_url.clone();
        let update_url_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx)
                .placeholder("https://updates.example/tmail-manifest.json");
            if !initial_manifest_url.is_empty() {
                st.set_value(initial_manifest_url, window, cx);
            }
            st
        });
        let spam_rule_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("sender@domain.com or domain.com...")
        });
        let tag_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("New tag (e.g. Finance, Work)...")
        });
        let new_folder_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Custom folder name...")
        });
        let vault_cur_pw_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("Current Master Password...")
        });
        let vault_new_pw_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("New Master Password (min 8 characters)...")
        });
        let vault_confirm_pw_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("Confirm New Master Password...")
        });
        let account_identities: HashMap<String, AccountIdentityRecord> = HashMap::new();
        let mail_filter_rules = Vec::new();
        let identity_aliases_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("alias1@domain.com, alias2@domain.com")
        });
        let identity_sig_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(3)
                .placeholder("Signature text (inserted with -- )...")
        });
        let filter_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Rule name (e.g. Invoices)..."));
        let filter_from_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("From contains..."));
        let filter_subject_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Subject contains..."));
        let filter_value_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Tag or folder name..."));
        let p_host_init = settings.proxy.host.clone();
        let proxy_host_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("127.0.0.1 / proxy.example.com");
            st.set_value(p_host_init, window, cx);
            st
        });
        let p_port_init = settings.proxy.port.to_string();
        let proxy_port_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("7890");
            st.set_value(p_port_init, window, cx);
            st
        });
        let p_user_init = settings.proxy.username.clone().unwrap_or_default();
        let proxy_user_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("Username (optional)");
            st.set_value(p_user_init, window, cx);
            st
        });
        let proxy_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(if settings.proxy.has_password {
                    "•••••• (saved)"
                } else {
                    "Password (optional)"
                })
        });
        let p_bypass_init = settings.proxy.bypass_list.join(", ");
        let proxy_bypass_input = cx.new(|cx| {
            let mut st =
                InputState::new(window, cx).placeholder("localhost, 127.0.0.1, *.local, 10.0.0.0/8");
            st.set_value(p_bypass_init, window, cx);
            st
        });
        let d_srv_init = settings.dns.servers.join(", ");
        let dns_servers_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx)
                .placeholder("1.1.1.1 / https://1.1.1.1/dns-query / 9.9.9.9:853");
            st.set_value(d_srv_init, window, cx);
            st
        });
        let d_sni_init = settings.dns.dot_tls_server_name.clone().unwrap_or_default();
        let dns_dot_sni_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("DoT TLS SNI (optional)");
            st.set_value(d_sni_init, window, cx);
            st
        });
        let d_boot_init = settings.dns.bootstrap_ips.join(", ");
        let dns_bootstrap_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("Bootstrap IP (optional)");
            st.set_value(d_boot_init, window, cx);
            st
        });
        let av_cli_init = settings.custom_av_cli_path.clone().unwrap_or_default();
        let custom_av_cli_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx)
                .placeholder("C:\\Tools\\clamscan.exe (optional)");
            st.set_value(av_cli_init, window, cx);
            st
        });
        let import_folder_name_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("Imported");
            st.set_value("Imported".to_owned(), window, cx);
            st
        });
        let tb_primary_pw_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("Thunderbird Primary Password (leave empty if none)")
        });
        let tb_detected_profiles = Vec::new();
        let pim = pim_actions::PimShellState::init_fast(window, cx);

        let wizard_label_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Display name (optional)"));
        let wizard_email_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("name@example.com"));
        let wizard_secret_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(false)
                .placeholder("OAuth2 Client ID or App Password / Token...")
        });
        let wizard_imap_host_init = wizard.imap_host.clone();
        let wizard_imap_host_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("imap.example.com");
            st.set_value(wizard_imap_host_init, window, cx);
            st
        });
        let wizard_imap_port_init = wizard.imap_port_text.clone();
        let wizard_imap_port_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("993");
            st.set_value(wizard_imap_port_init, window, cx);
            st
        });
        let wizard_smtp_host_init = wizard.smtp_host.clone();
        let wizard_smtp_host_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("smtp.example.com");
            st.set_value(wizard_smtp_host_init, window, cx);
            st
        });
        let wizard_smtp_port_init = wizard.smtp_port_text.clone();
        let wizard_smtp_port_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("465");
            st.set_value(wizard_smtp_port_init, window, cx);
            st
        });
        let wizard_jmap_init = wizard.jmap_session_url.clone();
        let wizard_jmap_url_input = cx.new(|cx| {
            let mut st = InputState::new(window, cx)
                .placeholder("https://api.fastmail.com/.well-known/jmap");
            st.set_value(wizard_jmap_init, window, cx);
            st
        });
        let wizard_inputs = WizardInputHandles {
            label: wizard_label_input.clone(),
            email: wizard_email_input.clone(),
            secret: wizard_secret_input.clone(),
            imap_host: wizard_imap_host_input.clone(),
            imap_port: wizard_imap_port_input.clone(),
            smtp_host: wizard_smtp_host_input.clone(),
            smtp_port: wizard_smtp_port_input.clone(),
            jmap_url: wizard_jmap_url_input.clone(),
        };

        let compose_to_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Comma-separated recipient emails..."));
        let compose_cc_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Optional Cc recipients..."));
        let compose_bcc_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Bcc recipients (SMTP RCPT only; omitted from MIME headers)...")
        });
        let compose_subject_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Message subject..."));
        let compose_body_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(12)
                .placeholder("Write encrypted message (CJK IME + selection + Markdown supported)...")
        });
        let compose_inputs = ComposerInputHandles {
            to: compose_to_input.clone(),
            cc: compose_cc_input.clone(),
            bcc: compose_bcc_input.clone(),
            subject: compose_subject_input.clone(),
            body: compose_body_input.clone(),
        };

        let mut subscriptions = Vec::new();
        subscriptions.push(cx.subscribe_in(&search_input, window, |this, state, ev, _win, cx| {
            match ev {
                InputEvent::Change => {
                    this.search_query = state.read(cx).value().to_string();
                    this.server_matched_uids = None;
                    this.reload_messages_from_vault(cx);
                    cx.notify();
                }
                InputEvent::Focus | InputEvent::Blur => {
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    this.reload_messages_from_vault(cx);
                    cx.notify();
                }
            }
        }));
        subscriptions.push(cx.subscribe_in(
            &folder_filter_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.folder_filter_query = state.read(cx).value().to_string();
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(&find_input, window, |this, state, ev, _win, cx| {
            if matches!(ev, InputEvent::Change) {
                this.find_in_page_query = state.read(cx).value().to_string();
                this.find_match_idx = 0;
                cx.notify();
            }
        }));
        subscriptions.push(cx.subscribe_in(
            &cmd_palette_input,
            window,
            |this, state, ev, win, cx| match ev {
                InputEvent::Change => {
                    this.command_palette.query = state.read(cx).value().to_string();
                    this.command_palette.selected_idx = 0;
                    cx.notify();
                }
                InputEvent::PressEnter { .. } => {
                    let items = crate::command_palette::build_filtered_palette_items(
                        &this.command_palette.query,
                        this.settings.shortcut_scheme,
                        this.settings.language,
                        &this.folders,
                        &this.accounts,
                        &this.messages,
                    );
                    if let Some(item) = items.get(this.command_palette.selected_idx).cloned() {
                        this.execute_palette_command(item.kind, win, cx);
                    }
                }
                _ => {}
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &update_url_input,
            window,
            |this, state, ev, _win, cx| match ev {
                InputEvent::Change => {
                    this.settings.update_manifest_url = state.read(cx).value().to_string();
                    this.persist_settings();
                }
                InputEvent::PressEnter { .. } => {
                    this.trigger_update_check(cx);
                }
                _ => {}
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &spam_rule_input,
            window,
            |this, _state, ev, win, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.add_spam_rule_from_input(Some(win), cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &tag_input,
            window,
            |this, _state, ev, win, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.add_custom_tag_to_current_message(Some(win), cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &new_folder_input,
            window,
            |this, _state, ev, win, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.create_custom_folder_from_input(Some(win), cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_label_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.wizard.label = state.read(cx).value().to_string();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_email_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.wizard.email = state.read(cx).value().to_string();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_secret_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.wizard.secret_or_client_id = state.read(cx).value().to_string();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_imap_host_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.wizard.imap_host = state.read(cx).value().to_string();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_imap_port_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    let raw = state.read(cx).value().to_string();
                    this.wizard.imap_port_text = raw.clone();
                    if let Ok(port) = raw.trim().parse::<u16>() {
                        if port > 0 {
                            this.wizard.imap_port = port;
                        }
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_smtp_host_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.wizard.smtp_host = state.read(cx).value().to_string();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_smtp_port_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    let raw = state.read(cx).value().to_string();
                    this.wizard.smtp_port_text = raw.clone();
                    if let Ok(port) = raw.trim().parse::<u16>() {
                        if port > 0 {
                            this.wizard.smtp_port = port;
                        }
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &wizard_jmap_url_input,
            window,
            |this, state, ev, _win, cx| {
                if matches!(ev, InputEvent::Change) {
                    this.wizard.jmap_session_url = state.read(cx).value().to_string();
                }
            },
        ));

        for (field_ix, input_ent) in [
            (0usize, compose_to_input),
            (1usize, compose_cc_input),
            (2usize, compose_bcc_input),
            (3usize, compose_subject_input),
        ] {
            subscriptions.push(cx.subscribe_in(
                &input_ent,
                window,
                move |this, state, ev, _win, cx| match ev {
                    InputEvent::Change => {
                        let val = state.read(cx).value().to_string();
                        if let Some(comp) = this.composer.as_mut() {
                            match field_ix {
                                0 => comp.to_input = val,
                                1 => comp.cc_input = val,
                                2 => comp.bcc_input = val,
                                _ => comp.subject = val,
                            }
                        }
                        this.schedule_draft_autosave(cx);
                        cx.notify();
                    }
                    InputEvent::PressEnter {
                        secondary: true, ..
                    } => {
                        this.send_active_composer(cx);
                    }
                    _ => {}
                },
            ));
        }
        subscriptions.push(cx.subscribe_in(
            &compose_body_input,
            window,
            |this, state, ev, _win, cx| match ev {
                InputEvent::Change => {
                    let val = state.read(cx).value().to_string();
                    if let Some(comp) = this.composer.as_mut() {
                        comp.body_text = val;
                    }
                    this.schedule_draft_autosave(cx);
                    cx.notify();
                }
                InputEvent::PressEnter {
                    secondary: true, ..
                } => {
                    this.send_active_composer(cx);
                }
                _ => {}
            },
        ));

        subscriptions.push(cx.observe_window_appearance(window, |this, win, cx| {
            this.system_is_dark = matches!(
                win.appearance(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            );
            this.apply_theme_settings(Some(win), cx);
            cx.notify();
        }));
        subscriptions.push(cx.observe_window_bounds(window, |this, win, cx| {
            this.schedule_window_bounds_save(win, cx);
        }));

        let system_is_dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        let effective_dark = settings.effective_dark_mode(system_is_dark);
        settings.dark_html_adapt = effective_dark;

        let vp_w: f32 = window.viewport_size().width.into();
        let bp = ResponsiveBreakpoint::from_viewport_width(vp_w);
        let init_reader_w = compute_dynamic_reader_width_px(
            vp_w,
            bp,
            f32::from(settings.sidebar_width_px),
            f32::from(settings.list_width_px),
            settings.reading_pane_layout,
            true,
        );
        window.set_rem_size(px(16.0 * f32::from(settings.ui_zoom_percent.clamp(90, 150)) / 100.0));

        let initial_sandbox_caps = SandboxCapabilities {
            status: SandboxStatus::Enforced,
            detail: "Probing OS sandbox in background...".to_owned(),
        };
        let storage_stats = mail_app_host::storage_bridge::BlobStorageStats::default();
        let data_overview = vault.data_dir_overview_fast();
        let v29 = v29_backup_storage::V29BackupStorageState::new(
            &settings.backup,
            settings.remote_image_cache_max_mib,
            data_overview,
            window,
            cx,
        );
        let mut shell = Self {
            focus_handle: cx.focus_handle(),
            is_dark: effective_dark,
            system_is_dark,
            active_tab: if initial_gallery {
                ActiveTab::Gallery
            } else {
                ActiveTab::Inbox
            },
            show_sidebar: true,
            small_pane_mode: SmallViewportMode::List,
            show_ledger_popover: false,
            search_query: String::new(),
            search_input,
            folder_filter_query: String::new(),
            folder_filter_input,
            tags_expanded: true,
            active_tag_filter: None,
            find_input,
            cmd_palette_input,
            update_url_input,
            wizard_inputs,
            compose_inputs,
            _subscriptions: subscriptions,
            monochrome_folder_icons: settings.monochrome_folder_icons,
            wizard,
            pending_undo_outbound: None,
            vault,
            accounts,
            configured_endpoint_accounts,
            active_account_id: None,
            folders,
            active_folder_id,
            messages,
            active_attachments,
            ledger_entries,
            ledger_total_count,
            ledger_popover_scroll: ScrollHandle::new(),
            selected_msg_id,
            density,
            filter: QuickFilter::All,
            prefer_plain_text: false,
            allow_remote_for_current: false,
            resolved_remote_images: HashMap::new(),
            cached_remote_image_urls: HashSet::new(),
            remote_failed_reasons: HashMap::new(),
            auto_remote_attempted_msg_id: None,
            show_whitelist_popover: false,
            show_remote_urls_popover: false,
            show_account_switcher: false,
            show_about_modal: false,
            show_move_popover: false,
            show_full_headers: false,
            raw_source_modal: None,
            pending_save_confirm: None,
            open_check_modal: None,
            scanning_attachments: HashSet::new(),
            previewing_pdf_attachment: None,
            cached_otp: std::cell::RefCell::new(None),
            message_list_limit: 200,
            pending_sync_compose_inputs: false,
            pending_apply_theme_rem: false,
            whitelist_rules,
            quarantine_entries,
            security_center,
            manual_dkim_note: None,
            find_in_page_open: false,
            find_in_page_query: String::new(),
            find_match_idx: 0,
            selected_text_box_range: None,
            selecting_text_boxes: false,
            confirm_link_target: None,
            resize_debounce_gen: 0,
            bounds_debounce_gen: 0,
            persist_window_bounds,
            zoom_milli: 1000,
            last_reader_viewport_w: init_reader_w,
            known_contact_domains,
            hovered_link: None,
            open_message_tabs: Vec::new(),
            focus_region: FocusRegion::MessageList,
            keyboard_focus_visible: false,
            selected_msg_ids: HashSet::new(),
            selection_anchor_id: None,
            list_scroll_handle: VirtualListScrollHandle::new(),
            ulist_scroll_handle: UniformListScrollHandle::new(),
            vlist: virtual_mailbox::VirtualMailboxState::new(),
            bulk_sync_snap: BulkSyncLiveSnapshot::default(),
            bulk_sync_watcher_started: false,
            sidebar_scroll_handle: ScrollHandle::new(),
            reader_scroll_handle: ScrollHandle::new(),
            settings_scroll_handle: ScrollHandle::new(),
            supervisor: Arc::new(Mutex::new(WorkerSupervisor::discover())),
            latest_render: None,
            render_cache: RenderedMailCache::new(MAX_RENDER_CACHE_ENTRIES, MAX_RENDER_CACHE_BYTES),
            render_in_flight: false,
            render_generation: 0,
            render_started_at: None,
            prerender_generation: 0,
            prerender_in_flight: false,
            sync_in_flight: false,
            backfill_in_flight: false,
            server_search_in_flight: false,
            server_matched_uids: None,
            sandbox_caps: initial_sandbox_caps,
            idle_generation: 0,
            idle_watch_generation: 0,
            oauth_cancel: None,
            settings,
            cli_high_contrast,
            composer: None,
            saved_drafts,
            command_palette: CommandPaletteState::default(),
            undo_action_toast: None,
            action_toast_gen: 0,
            precache_note: None,
            update_checking: false,
            update_downloading: false,
            available_update: None,
            update_note: None,
            sync_cursors,
            sync_failures,
            pending_delete_account_id: None,
            collapsed_thread_roots: HashSet::new(),
            pgp_keys,
            smime_certs,
            spam_stats,
            spam_rules,
            spam_rule_kind: SpamRuleKind::BlockSender,
            spam_rule_input,
            tag_editor_open: false,
            tag_input,
            new_folder_open: false,
            new_folder_input,
            pending_delete_folder_id: None,
            pending_empty_folder_confirm: None,
            pending_perm_delete_ids: None,
            on_lock_vault,
            vault_pw_editor_open: false,
            vault_pw_show: false,
            vault_pw_busy: false,
            vault_pw_note: None,
            vault_cur_pw_input,
            vault_new_pw_input,
            vault_confirm_pw_input,
            folder_sync_in_flight: false,
            account_identities,
            editing_identity_account_id: None,
            identity_aliases_input,
            identity_sig_input,
            identity_sig_enabled: false,
            mail_filter_rules,
            filter_name_input,
            filter_from_input,
            filter_subject_input,
            filter_value_input,
            filter_action_kind: MailFilterActionKind::AddTag,
            filter_require_att: false,
            pgp_key_note: None,
            decrypted_pgp_report: None,
            active_pdf_preview: None,
            active_spam_assessment: None,
            proxy_host_input,
            proxy_port_input,
            proxy_user_input,
            proxy_pass_input,
            proxy_bypass_input,
            dns_servers_input,
            dns_dot_sni_input,
            dns_bootstrap_input,
            custom_av_cli_input,
            clamav_busy: false,
            clamav_note: None,
            pending_av_cli_input_sync: None,
            last_taskbar_unread: None,
            taskbar_badge_retries: 0,
            proxy_test_note: None,
            dns_test_note: None,
            import_folder_name_input,
            tb_primary_pw_input,
            tb_include_messages: true,
            tb_detected_profiles,
            import_in_flight: false,
            import_note: None,
            storage_stats,
            settings_storage_loaded: false,
            settings_storage_loading: false,
            storage_migrating: false,
            storage_migrate_pause: Arc::new(AtomicBool::new(false)),
            storage_gc_busy: false,
            storage_note: None,
            pim,
            v29,
            status_note: format!(
                "Zero-egress renderer · CJK: {}",
                CJK_FALLBACK_ORDER.join(" -> ")
            ),
        };
        shell.refresh_localized_placeholders(window, cx);
        shell.focus_handle.focus(window, cx);
        shell.start_initial_mailbox_load(cx);
        shell.start_deferred_startup_hydration(cx);
        shell.start_offline_recovery_watcher(cx);
        shell.start_pim_reminder_watcher(cx);
        shell.start_notification_click_watcher(window, cx);
        shell.start_backup_schedule_watcher(cx);
        shell.start_bulk_sync_progress_watcher(cx);
        shell.schedule_startup_background_sync(cx);
        shell
    }

    pub(crate) fn sync_wizard_inputs(&self, window: &mut Window, cx: &mut Context<Self>) {
        let is_jmap = self.wizard.provider_id == "jmap";
        let is_oauth = !is_jmap && self.wizard.auth_mode == AuthMode::OAuth2Pkce;
        let should_mask = !is_oauth && !self.wizard.show_secret;
        let label = self.wizard.label.clone();
        let email = self.wizard.email.clone();
        let secret = self.wizard.secret_or_client_id.clone();
        let imap_host = self.wizard.imap_host.clone();
        let imap_port = self.wizard.imap_port_text.clone();
        let smtp_host = self.wizard.smtp_host.clone();
        let smtp_port = self.wizard.smtp_port_text.clone();
        let jmap_url = self.wizard.jmap_session_url.clone();
        self.wizard_inputs.label.update(cx, |s, cx| {
            if s.value().as_ref() != label {
                s.set_value(label, window, cx);
            }
        });
        self.wizard_inputs.email.update(cx, |s, cx| {
            if s.value().as_ref() != email {
                s.set_value(email, window, cx);
            }
        });
        self.wizard_inputs.secret.update(cx, |s, cx| {
            if s.value().as_ref() != secret {
                s.set_value(secret, window, cx);
            }
            s.set_masked(should_mask, window, cx);
        });
        self.wizard_inputs.imap_host.update(cx, |s, cx| {
            if s.value().as_ref() != imap_host {
                s.set_value(imap_host, window, cx);
            }
        });
        self.wizard_inputs.imap_port.update(cx, |s, cx| {
            if s.value().as_ref() != imap_port {
                s.set_value(imap_port, window, cx);
            }
        });
        self.wizard_inputs.smtp_host.update(cx, |s, cx| {
            if s.value().as_ref() != smtp_host {
                s.set_value(smtp_host, window, cx);
            }
        });
        self.wizard_inputs.smtp_port.update(cx, |s, cx| {
            if s.value().as_ref() != smtp_port {
                s.set_value(smtp_port, window, cx);
            }
        });
        self.wizard_inputs.jmap_url.update(cx, |s, cx| {
            if s.value().as_ref() != jmap_url {
                s.set_value(jmap_url, window, cx);
            }
        });
    }

    pub(crate) fn sync_composer_inputs_and_focus(
        &self,
        focus_body: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(comp) = self.composer.as_ref() else {
            return;
        };
        let to_v = comp.to_input.clone();
        let cc_v = comp.cc_input.clone();
        let bcc_v = comp.bcc_input.clone();
        let subj_v = comp.subject.clone();
        let body_v = comp.body_text.clone();
        self.compose_inputs
            .to
            .update(cx, |s, cx| s.set_value(to_v, window, cx));
        self.compose_inputs
            .cc
            .update(cx, |s, cx| s.set_value(cc_v, window, cx));
        self.compose_inputs
            .bcc
            .update(cx, |s, cx| s.set_value(bcc_v, window, cx));
        self.compose_inputs
            .subject
            .update(cx, |s, cx| s.set_value(subj_v, window, cx));
        self.compose_inputs
            .body
            .update(cx, |s, cx| s.set_value(body_v, window, cx));
        if focus_body {
            self.compose_inputs
                .body
                .read(cx)
                .focus_handle(cx)
                .focus(window, cx);
        } else {
            self.compose_inputs
                .to
                .read(cx)
                .focus_handle(cx)
                .focus(window, cx);
        }
    }
    pub(crate) fn render_v24_settings_cards(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.settings.language;
        let card = |title: &'static str, body: gpui::Div| {
            div()
                .p(p.sp(14.0))
                .rounded(p.r_lg)
                .bg(p.raised)
                .border_1()
                .border_color(p.border_subtle)
                .flex()
                .flex_col()
                .gap(p.sp(10.0))
                .child(div().text_size(p.sp(14.0)).text_color(p.text_primary).child(title))
                .child(body)
        };
        let chip = |id: gpui::ElementId, label: String, active: bool| {
            div()
                .id(id)
                .px(p.sp(10.0))
                .py(p.sp(4.0))
                .rounded(p.r_md)
                .bg(if active { p.selected } else { p.subtle_fill })
                .border_1()
                .border_color(if active { p.accent } else { p.border_subtle })
                .text_size(p.sp(11.5))
                .text_color(if active { p.accent } else { p.text_primary })
                .cursor_pointer()
                .child(label)
        };

        let mut ident_body = div().flex().flex_col().gap(p.sp(8.0));
        if self.accounts.is_empty() {
            ident_body = ident_body.child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "Add an account first to configure sender aliases and signatures.",
                        "请先添加账户后再配置发件别名与邮件签名。",
                    )),
            );
        } else {
            let mut acct_pills = div().flex().flex_wrap().gap(p.sp(6.0));
            for (idx, acct) in self.accounts.iter().enumerate() {
                let aid = acct.id.clone();
                let active = self.editing_identity_account_id.as_deref() == Some(acct.id.as_str());
                let alias_cnt = self
                    .account_identities
                    .get(&acct.id)
                    .map(|i| i.parsed_aliases().len())
                    .unwrap_or(0);
                let label = if alias_cnt > 0 {
                    format!("{} ({alias_cnt})", acct.email)
                } else {
                    acct.email.clone()
                };
                acct_pills = acct_pills.child(
                    chip(gpui::SharedString::from(format!("set-ident-acct-{idx}")).into(), label, active)
                        .on_click(cx.listener(move |this, _, win, cx| {
                            this.open_identity_editor(aid.clone(), win, cx);
                        })),
                );
            }
            ident_body = ident_body.child(acct_pills);
            if self.editing_identity_account_id.is_some() {
                ident_body = ident_body
                    .child(
                        div()
                            .id("set-ident-aliases-box")
                            .px(p.sp(8.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .child(
                                gpui_component::input::Input::new(&self.identity_aliases_input)
                                    .small()
                                    .appearance(false)
                                    .bordered(false),
                            ),
                    )
                    .child(
                        div()
                            .id("set-ident-sig-box")
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .child(
                                gpui_component::input::Textarea::new(&self.identity_sig_input)
                                    .small()
                                    .appearance(false)
                                    .bordered(false),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(6.0))
                            .child(
                                chip(
                                    gpui::SharedString::from("set-ident-sig-toggle").into(),
                                    if self.identity_sig_enabled {
                                        tr(lang, "Auto-Insert Signature: ON", "自动插入签名：开").to_owned()
                                    } else {
                                        tr(lang, "Auto-Insert Signature: OFF", "自动插入签名：关").to_owned()
                                    },
                                    self.identity_sig_enabled,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.identity_sig_enabled = !this.identity_sig_enabled;
                                    cx.notify();
                                })),
                            )
                            .child(
                                div()
                                    .id("set-ident-save")
                                    .px(p.sp(10.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_md)
                                    .bg(p.accent)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, win, cx| {
                                        this.save_editing_identity(win, cx);
                                    }))
                                    .child(tr(lang, "Save Identity", "保存别名与签名")),
                            ),
                    );
            }
        }
        let identities_card = card(
            tr(
                lang,
                "Sender Aliases & Email Signatures (Per-Account)",
                "发件别名与邮件签名（按账户配置）",
            ),
            ident_body,
        );

        let mut filter_body = div().flex().flex_col().gap(p.sp(8.0));
        let kinds = [
            (MailFilterActionKind::AddTag, tr(lang, "Add Tag", "加标签")),
            (MailFilterActionKind::MoveToFolder, tr(lang, "Move Folder", "移动文件夹")),
            (MailFilterActionKind::Archive, tr(lang, "Archive", "归档")),
            (MailFilterActionKind::MarkRead, tr(lang, "Mark Read", "标已读")),
            (MailFilterActionKind::Star, tr(lang, "Star", "加星")),
        ];
        let mut kind_row = div().flex().flex_wrap().gap(p.sp(6.0));
        for (k, lbl) in kinds {
            kind_row = kind_row.child(
                chip(
                    gpui::SharedString::from(format!("set-flt-kind-{}", k.as_str())).into(),
                    lbl.to_owned(),
                    self.filter_action_kind == k,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.filter_action_kind = k;
                    cx.notify();
                })),
            );
        }
        filter_body = filter_body
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .id("set-flt-name")
                            .w(p.sp(180.0))
                            .px(p.sp(8.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .child(gpui_component::input::Input::new(&self.filter_name_input).small().appearance(false).bordered(false)),
                    )
                    .child(
                        div()
                            .id("set-flt-from")
                            .w(p.sp(180.0))
                            .px(p.sp(8.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .child(gpui_component::input::Input::new(&self.filter_from_input).small().appearance(false).bordered(false)),
                    )
                    .child(
                        div()
                            .id("set-flt-subj")
                            .w(p.sp(180.0))
                            .px(p.sp(8.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .child(gpui_component::input::Input::new(&self.filter_subject_input).small().appearance(false).bordered(false)),
                    )
                    .child(
                        div()
                            .id("set-flt-val")
                            .w(p.sp(180.0))
                            .px(p.sp(8.0))
                            .py(p.sp(3.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .child(gpui_component::input::Input::new(&self.filter_value_input).small().appearance(false).bordered(false)),
                    ),
            )
            .child(kind_row)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(p.sp(6.0))
                    .child(
                        chip(
                            gpui::SharedString::from("set-flt-req-att").into(),
                            if self.filter_require_att {
                                tr(lang, "Has Attachment ✓", "必须含附件 ✓").to_owned()
                            } else {
                                tr(lang, "Any Attachment", "不限附件").to_owned()
                            },
                            self.filter_require_att,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.filter_require_att = !this.filter_require_att;
                            cx.notify();
                        })),
                    )
                    .child(
                        div()
                            .id("set-flt-add")
                            .px(p.sp(10.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(p.accent)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_on_accent)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, win, cx| {
                                this.add_mail_filter_rule_from_inputs(win, cx);
                            }))
                            .child(tr(lang, "Add Filter Rule", "添加过滤规则")),
                    )
                    .child(
                        chip(
                            gpui::SharedString::from("set-flt-apply-now").into(),
                            tr(lang, "Apply Rules Now", "立即应用规则").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.apply_mail_filter_rules_now(cx);
                        })),
                    ),
            );
        if self.mail_filter_rules.is_empty() {
            filter_body = filter_body.child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "No local mail filter rules configured yet (zero egress).",
                        "尚未配置本地邮件过滤规则（零外联）。",
                    )),
            );
        } else {
            for (idx, r) in self.mail_filter_rules.iter().enumerate() {
                let rid_tog = r.id.clone();
                let rid_del = r.id.clone();
                let next_en = !r.enabled;
                filter_body = filter_body.child(
                    div()
                        .p(p.sp(8.0))
                        .rounded(p.r_md)
                        .bg(p.list)
                        .border_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(p.sp(8.0))
                        .child(
                            div()
                                .text_size(p.sp(11.5))
                                .text_color(p.text_primary)
                                .child(format!(
                                    "{} · {} -> {} {}",
                                    r.name,
                                    if !r.match_from.is_empty() {
                                        r.match_from.as_str()
                                    } else if !r.match_subject.is_empty() {
                                        r.match_subject.as_str()
                                    } else {
                                        "has:attachment"
                                    },
                                    mail_core::presentation::filter_action_kind_label(
                                        lang,
                                        r.action_kind,
                                    ),
                                    r.action_value
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(p.sp(6.0))
                                .child(
                                    chip(
                                        gpui::SharedString::from(format!("set-flt-tog-{idx}")).into(),
                                        if r.enabled {
                                            tr(lang, "Enabled", "已启用").to_owned()
                                        } else {
                                            tr(lang, "Disabled", "已停用").to_owned()
                                        },
                                        r.enabled,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.vault.toggle_mail_filter_rule(&rid_tog, next_en);
                                        this.mail_filter_rules =
                                            this.vault.list_mail_filter_rules().unwrap_or_default();
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    chip(
                                        gpui::SharedString::from(format!("set-flt-del-{idx}")).into(),
                                        tr(lang, "Delete", "删除").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = this.vault.delete_mail_filter_rule(&rid_del);
                                        this.mail_filter_rules =
                                            this.vault.list_mail_filter_rules().unwrap_or_default();
                                        cx.notify();
                                    })),
                                ),
                        ),
                );
            }
        }
        let filters_card = card(
            tr(
                lang,
                "Local Mail Filter Rules (Zero-Egress Auto-Sorting)",
                "本地邮件过滤规则（零外联自动分拣）",
            ),
            filter_body,
        );

        div()
            .flex()
            .flex_col()
            .gap(p.sp(14.0))
            .child(self.render_bulk_sync_settings_card(p, cx))
            .child(self.render_v25_network_and_av_cards(p, cx))
            .child(identities_card)
            .child(filters_card)
            .into_any_element()
    }
}

impl Focusable for TmailShell {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TmailShell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.pending_apply_theme_rem {
            self.pending_apply_theme_rem = false;
            self.apply_theme_settings(Some(window), cx);
        }
        if self.pending_sync_compose_inputs {
            self.pending_sync_compose_inputs = false;
            if self.composer.is_some() {
                self.sync_composer_inputs_and_focus(true, window, cx);
            }
        }
        self.sync_pim_inputs_if_needed(window, cx);
        let total_inbox_unread: u32 = self
            .folders
            .iter()
            .filter(|f| f.kind == mail_core::presentation::FolderKind::Inbox)
            .map(|f| f.unread_count)
            .sum();
        if self.last_taskbar_unread != Some(total_inbox_unread) {
            let applied = mail_platform::set_taskbar_unread_badge(total_inbox_unread);
            let done = applied || !cfg!(target_os = "windows") || self.taskbar_badge_retries >= 5;
            if done {
                let title = if applied {
                    "Tmail".to_owned()
                } else {
                    mail_platform::format_window_title_with_unread(total_inbox_unread)
                };
                window.set_window_title(&title);
                self.last_taskbar_unread = Some(total_inbox_unread);
                self.taskbar_badge_retries = 0;
            } else {
                self.taskbar_badge_retries = self.taskbar_badge_retries.saturating_add(1);
            }
        }
        let p = TmailPalette::from_config_scaled(
            self.is_dark,
            self.settings.high_contrast || self.cli_high_contrast,
            f32::from(self.settings.radius_base),
            self.settings.ui_zoom_percent,
        );
        let vp_w: f32 = window.viewport_size().width.into();
        let bp = ResponsiveBreakpoint::from_viewport_width(vp_w);
        let eff_sidebar_w = if bp == ResponsiveBreakpoint::L {
            216.0
        } else {
            f32::from(clamp_sidebar_width_px(self.settings.sidebar_width_px))
        };
        let eff_list_w = if bp == ResponsiveBreakpoint::L {
            320.0
        } else {
            f32::from(clamp_list_width_px(self.settings.list_width_px))
        };
        let target_reader_w = compute_dynamic_reader_width_px(
            vp_w,
            bp,
            eff_sidebar_w,
            eff_list_w,
            self.settings.reading_pane_layout,
            self.show_sidebar,
        );
        if self.active_tab == ActiveTab::Inbox
            && self.settings.reading_pane_layout != ReadingPaneLayout::Off
            && target_reader_w.abs_diff(self.last_reader_viewport_w) >= 24
        {
            self.last_reader_viewport_w = target_reader_w;
            self.schedule_debounced_render(cx);
        }

        let visible_indices = self.visible_message_indices();
        let body: AnyElement = match self.active_tab {
            ActiveTab::Composer => {
                if self.composer.is_none() {
                    let (aid, email) = self.active_sender_account(None);
                    let domains = self.known_domains_for(&aid);
                    self.composer = Some(ComposerState::new_blank(aid, email, domains));
                }
                let comp_ref = self.composer.as_ref().expect("initialized composer");
                let has_own_key = self
                    .pgp_keys
                    .iter()
                    .any(|k| k.has_private_key && k.account_id == comp_ref.account_id);
                let has_own_cert = self
                    .smime_certs
                    .iter()
                    .any(|c| c.has_private_key && c.account_id == comp_ref.account_id);
                let lang = self.settings.language;
                let pgp_hint = match comp_ref.protection_mode {
                    mail_app_host::storage_bridge::OutboundProtectionMode::None => None,
                    mail_app_host::storage_bridge::OutboundProtectionMode::PgpMime => Some(
                        if has_own_key {
                            tr(lang, "PGP/MIME RFC 9788 Active ✓", "PGP/MIME RFC 9788 已启用 ✓")
                        } else {
                            tr(lang, "Missing Account PGP Key", "缺少此账户的 PGP 密钥")
                        },
                    ),
                    mail_app_host::storage_bridge::OutboundProtectionMode::Smime => Some(
                        if has_own_cert {
                            tr(lang, "S/MIME 4.0 RFC 9788 Active ✓", "S/MIME 4.0 RFC 9788 已启用 ✓")
                        } else {
                            tr(lang, "Missing Account S/MIME Cert", "缺少此账户的 S/MIME 证书")
                        },
                    ),
                };
                let comp_el = crate::composer::render_composer_pane(
                    comp_ref,
                    self.settings.language,
                    &self.compose_inputs,
                    &self.accounts,
                    &self.saved_drafts,
                    &self.pim.contacts,
                    self.settings.utc_date_enabled,
                    self.settings.strip_x_mailer,
                    pgp_hint,
                    &p,
                    |this, email, window, cx| {
                        if let Some(c) = this.composer.as_mut() {
                            let cur = c.to_input.trim();
                            let next = if cur.is_empty() {
                                email
                            } else if let Some((prefix, _)) = cur.rsplit_once(',') {
                                format!("{}, {}", prefix.trim(), email)
                            } else {
                                email
                            };
                            c.to_input = next.clone();
                            this.compose_inputs
                                .to
                                .update(cx, |s, cx| s.set_value(next, window, cx));
                        }
                        this.schedule_draft_autosave(cx);
                        cx.notify();
                    },
                    |this, idx, cx| {
                        if let Some(acct) = this.accounts.get(idx).cloned() {
                            let domains = this.known_domains_for(&acct.id);
                            if let Some(c) = this.composer.as_mut() {
                                c.account_id = acct.id;
                                c.from_email = acct.email;
                                c.known_domains = domains;
                            }
                            this.schedule_draft_autosave(cx);
                            cx.notify();
                        }
                    },
                    |this, cx| {
                        if let Some(c) = this.composer.as_mut() {
                            c.show_cc_bcc = !c.show_cc_bcc;
                        }
                        cx.notify();
                    },
                    |this, mode, cx| {
                        if let Some(c) = this.composer.as_mut() {
                            c.body_mode = mode;
                        }
                        this.schedule_draft_autosave(cx);
                        cx.notify();
                    },
                    |this, action, window, cx| {
                        let next_body = this
                            .composer
                            .as_ref()
                            .map(|c| crate::composer::append_markdown_snippet(&c.body_text, action))
                            .unwrap_or_default();
                        if let Some(c) = this.composer.as_mut() {
                            c.body_text = next_body.clone();
                        }
                        this.compose_inputs
                            .body
                            .update(cx, |ta, cx| ta.set_value(next_body, window, cx));
                        this.schedule_draft_autosave(cx);
                        cx.notify();
                    },
                    |this, cx| {
                        if let Some(c) = this.composer.as_mut() {
                            c.protection_mode = match c.protection_mode {
                                mail_app_host::storage_bridge::OutboundProtectionMode::None => {
                                    mail_app_host::storage_bridge::OutboundProtectionMode::PgpMime
                                }
                                mail_app_host::storage_bridge::OutboundProtectionMode::PgpMime => {
                                    mail_app_host::storage_bridge::OutboundProtectionMode::Smime
                                }
                                mail_app_host::storage_bridge::OutboundProtectionMode::Smime => {
                                    mail_app_host::storage_bridge::OutboundProtectionMode::None
                                }
                            };
                        }
                        cx.notify();
                    },
                    |this, idx, cx| {
                        if let Some(c) = this.composer.as_mut() {
                            if let Some(att) = c.attachments.get_mut(idx) {
                                att.keep_image_metadata = !att.keep_image_metadata;
                            }
                        }
                        this.schedule_draft_autosave(cx);
                        cx.notify();
                    },
                    |this, idx, cx| {
                        if let Some(c) = this.composer.as_mut() {
                            if idx < c.attachments.len() {
                                c.attachments.remove(idx);
                            }
                        }
                        this.schedule_draft_autosave(cx);
                        cx.notify();
                    },
                    |this, cx| this.attach_files_via_dialog(cx),
                    |this, cx| {
                        if let Some(c) = this.composer.as_mut() {
                            c.confirm_risky_attachments = !c.confirm_risky_attachments;
                        }
                        cx.notify();
                    },
                    |this, draft, cx| {
                        let (_, email) = this.active_sender_account(Some(&draft.account_id));
                        let domains = this.known_domains_for(&draft.account_id);
                        let body = this.vault.load_draft_body(&draft).unwrap_or_default();
                        this.composer = Some(ComposerState::from_draft(draft, email, body, domains));
                        this.pending_sync_compose_inputs = true;
                        this.status_note = tr(
                            this.settings.language,
                            "Loaded encrypted draft into composer.",
                            "已将加密草稿加载到写信栏。",
                        )
                        .to_owned();
                        cx.notify();
                    },
                    |this, cx| this.save_current_draft_now(cx),
                    |this, cx| {
                        if let Some(did) = this.composer.as_ref().and_then(|c| c.draft_id.clone()) {
                            let _ = this.vault.delete_draft(&did);
                        }
                        this.composer = None;
                        this.saved_drafts = this.vault.list_drafts(None).unwrap_or_default();
                        this.active_tab = ActiveTab::Inbox;
                        cx.notify();
                    },
                    |this, cx| this.send_active_composer(cx),
                    cx,
                );
                let lang = self.settings.language;
                let active_ident = self
                    .account_identities
                    .get(&comp_ref.account_id)
                    .cloned();
                let primary_email = self
                    .accounts
                    .iter()
                    .find(|a| a.id == comp_ref.account_id)
                    .map(|a| a.email.clone())
                    .unwrap_or_else(|| comp_ref.from_email.clone());
                let mut identity_bar: Option<AnyElement> = None;
                if let Some(ident) = active_ident {
                    let aliases = ident.parsed_aliases();
                    let has_sig = !ident.signature_text.trim().is_empty();
                    if !aliases.is_empty() || has_sig {
                        let mut bar = div()
                            .w_full()
                            .px(p.sp(18.0))
                            .py(p.sp(6.0))
                            .bg(p.raised)
                            .border_b_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(p.sp(6.0));
                        if !aliases.is_empty() {
                            bar = bar.child(
                                div()
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_tertiary)
                                    .child(tr(lang, "From Alias:", "发件别名：")),
                            );
                            let mut choices = vec![primary_email];
                            for al in aliases {
                                if !choices.contains(&al) {
                                    choices.push(al);
                                }
                            }
                            for (aidx, em) in choices.into_iter().enumerate() {
                                let selected = comp_ref.from_email.eq_ignore_ascii_case(&em);
                                let em_click = em.clone();
                                bar = bar.child(
                                    div()
                                        .id(gpui::SharedString::from(format!("comp-alias-{aidx}")))
                                        .px(p.sp(8.0))
                                        .py(p.sp(2.0))
                                        .rounded(p.r_md)
                                        .bg(if selected { p.selected } else { p.subtle_fill })
                                        .border_1()
                                        .border_color(if selected { p.accent } else { p.border_subtle })
                                        .text_size(p.sp(11.0))
                                        .text_color(if selected { p.accent } else { p.text_primary })
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(c) = this.composer.as_mut() {
                                                c.from_email = em_click.clone();
                                            }
                                            this.schedule_draft_autosave(cx);
                                            cx.notify();
                                        }))
                                        .child(em),
                                );
                            }
                        }
                        if has_sig {
                            let sig_txt = ident.signature_text;
                            bar = bar.child(
                                div()
                                    .id("comp-insert-sig")
                                    .px(p.sp(8.0))
                                    .py(p.sp(2.0))
                                    .rounded(p.r_md)
                                    .bg(p.subtle_fill)
                                    .border_1()
                                    .border_color(p.border_subtle)
                                    .text_size(p.sp(11.0))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, win, cx| {
                                        if let Some(c) = this.composer.as_mut() {
                                            let next = mail_core::presentation::compose_body_with_signature(
                                                &c.body_text,
                                                &sig_txt,
                                            );
                                            c.body_text = next.clone();
                                            this.compose_inputs
                                                .body
                                                .update(cx, |s, cx| s.set_value(next, win, cx));
                                        }
                                        this.schedule_draft_autosave(cx);
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "+ Insert Signature", "+ 插入签名")),
                            );
                        }
                        identity_bar = Some(bar.into_any_element());
                    }
                }
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .child(self.render_activity_rail(&p, window, cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .flex()
                            .flex_col()
                            .when_some(identity_bar, |d, b| d.child(b))
                            .child(comp_el),
                    )
                    .into_any_element()
            }
            ActiveTab::Settings => {
                if let Some(new_path) = self.pending_av_cli_input_sync.take() {
                    self.custom_av_cli_input
                        .update(cx, |st, cx| st.set_value(new_path, window, cx));
                }
                self.flush_v29_pending_input_syncs(window, cx);
                let v24_cards_slot = self.render_v24_settings_cards(&p, cx);
                let settings_el = render_settings_view(
                    &self.settings,
                    self.density,
                    &self.accounts,
                    &self.configured_endpoint_accounts,
                    &self.sync_cursors,
                    &self.sync_failures,
                    self.pending_delete_account_id.as_deref(),
                    self.precache_note.as_deref(),
                    self.render_cache.len(),
                    self.prerender_in_flight,
                    &self.update_url_input,
                    self.update_checking,
                    self.update_downloading,
                    self.available_update.as_ref(),
                    self.update_note.as_deref(),
                    &self.vault.posture,
                    self.vault_pw_editor_open,
                    self.vault_pw_show,
                    self.vault_pw_busy,
                    self.vault_pw_note.as_ref(),
                    &self.vault_cur_pw_input,
                    &self.vault_new_pw_input,
                    &self.vault_confirm_pw_input,
                    &self.settings_scroll_handle,
                    &p,
                    v24_cards_slot,
                    |this, cx| {
                        this.vault_pw_editor_open = !this.vault_pw_editor_open;
                        this.vault_pw_note = None;
                        cx.notify();
                    },
                    |this, win, cx| this.toggle_vault_pw_visibility(win, cx),
                    |this, win, cx| this.apply_master_password_from_settings(win, cx),
                    |this, win, cx| this.switch_vault_to_os_keyring_from_settings(win, cx),
                    |this, cx| this.request_lock_vault(cx),
                    |this, acct_id, cx| this.cycle_account_color(&acct_id, cx),
                    |this, acct_id, win, cx| this.open_account_reauth_wizard(&acct_id, win, cx),
                    |this, acct_id, cx| {
                        this.pending_delete_account_id = Some(acct_id);
                        cx.notify();
                    },
                    |this, acct_id, cx| this.confirm_delete_account(acct_id, cx),
                    |this, cx| {
                        this.pending_delete_account_id = None;
                        cx.notify();
                    },
                    |this, lang, win, cx| {
                        this.settings.language = lang;
                        this.persist_settings();
                        this.refresh_localized_placeholders(win, cx);
                        cx.notify();
                    },
                    |this, pref, cx| {
                        this.set_theme_preference(pref, None, cx);
                    },
                    |this, cx| {
                        this.settings.high_contrast = !this.settings.high_contrast;
                        this.apply_theme_settings(None, cx);
                        cx.notify();
                    },
                    |this, radius, cx| {
                        this.settings.radius_base = radius;
                        this.apply_theme_settings(None, cx);
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.monochrome_folder_icons =
                            !this.settings.monochrome_folder_icons;
                        this.apply_theme_settings(None, cx);
                        cx.notify();
                    },
                    |this, density, cx| {
                        this.density = density;
                        this.settings.message_density = density;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, pct, cx| {
                        this.settings.ui_zoom_percent = pct;
                        this.pending_apply_theme_rem = true;
                        this.apply_theme_settings(None, cx);
                        cx.notify();
                    },
                    |this, layout, cx| {
                        this.settings.reading_pane_layout = layout;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.sidebar_width_px = 248;
                        this.settings.list_width_px = 360;
                        this.persist_settings();
                        this.status_note = tr(
                            this.settings.language,
                            "Reset column widths to 248 px / 360 px.",
                            "已重置栏宽为 248 px / 360 px。",
                        )
                        .to_owned();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.use_system_titlebar = !this.settings.use_system_titlebar;
                        this.persist_settings();
                        this.status_note = if this.settings.use_system_titlebar {
                            tr(
                                this.settings.language,
                                "System titlebar enabled (restart Tmail to apply window chrome).",
                                "已启用系统标题栏（重启 Tmail 后生效）。",
                            )
                            .to_owned()
                        } else {
                            tr(
                                this.settings.language,
                                "Custom titlebar restored (restart Tmail to apply window chrome).",
                                "已恢复自定义标题栏（重启 Tmail 后生效）。",
                            )
                            .to_owned()
                        };
                        cx.notify();
                    },
                    |this, mode, cx| {
                        this.settings.window_startup_mode = mode;
                        this.persist_settings();
                        this.status_note = match mode {
                            mail_core::domain::WindowStartupMode::RememberLast => tr(
                                this.settings.language,
                                "Window mode: Remember last size, position & maximized state.",
                                "窗体模式：记忆上次关闭时的大小、位置与最大化状态。",
                            ),
                            mail_core::domain::WindowStartupMode::AlwaysMaximized => tr(
                                this.settings.language,
                                "Window mode: Always open maximized on launch.",
                                "窗体模式：每次启动自动最大化。",
                            ),
                            mail_core::domain::WindowStartupMode::DefaultSize => tr(
                                this.settings.language,
                                "Window mode: Always open centered at 1280×820.",
                                "窗体模式：每次启动居中默认大小（1280×820）。",
                            ),
                        }
                        .to_owned();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.window_width_px = 1280;
                        this.settings.window_height_px = 820;
                        this.settings.window_x_px = None;
                        this.settings.window_y_px = None;
                        this.settings.window_maximized = false;
                        this.persist_settings();
                        this.status_note = tr(
                            this.settings.language,
                            "Reset persisted startup window size & position to default 1280×820.",
                            "已重置启动窗口大小、位置与最大化记忆为默认 1280×820。",
                        )
                        .to_owned();
                        cx.notify();
                    },
                    |this, scheme, cx| {
                        this.settings.shortcut_scheme = scheme;
                        this.persist_settings();
                        let label = mail_core::presentation::shortcut_scheme_label(
                            this.settings.language,
                            scheme,
                        );
                        this.status_note = if this.settings.language.is_zh() {
                            format!("快捷键方案已切换为：{label}")
                        } else {
                            format!("Shortcut scheme switched to {label}")
                        };
                        cx.notify();
                    },
                    |this, delay, cx| {
                        this.settings.undo_send_delay_secs = delay;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.utc_date_enabled = !this.settings.utc_date_enabled;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.strip_x_mailer = !this.settings.strip_x_mailer;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.strip_exif_default = !this.settings.strip_exif_default;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.privacy_notifications = !this.settings.privacy_notifications;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.notification_popup = !this.settings.notification_popup;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.notification_sound = !this.settings.notification_sound;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.notification_fullscreen_sound_only =
                            !this.settings.notification_fullscreen_sound_only;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.extract_verification_codes =
                            !this.settings.extract_verification_codes;
                        this.persist_settings();
                        this.status_note = if this.settings.extract_verification_codes {
                            tr(
                                this.settings.language,
                                "Local verification code (OTP) chip enabled.",
                                "已启用本地验证码（OTP）提取标签。",
                            )
                            .to_owned()
                        } else {
                            tr(
                                this.settings.language,
                                "Local verification code (OTP) chip disabled.",
                                "已禁用本地验证码（OTP）提取标签。",
                            )
                            .to_owned()
                        };
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.compose_in_tab = !this.settings.compose_in_tab;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.auto_sync_idle = !this.settings.auto_sync_idle;
                        this.persist_settings();
                        this.restart_idle_watcher(cx);
                        this.status_note = if this.settings.auto_sync_idle {
                            tr(
                                this.settings.language,
                                "Background IMAP IDLE watcher enabled for configured accounts",
                                "已为已配置账户启用后台 IMAP IDLE 实时推送监听",
                            )
                            .to_owned()
                        } else {
                            tr(
                                this.settings.language,
                                "Background IMAP IDLE watcher disabled (zero background egress)",
                                "已禁用后台 IMAP IDLE 监听（零后台外联）",
                            )
                            .to_owned()
                        };
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.prerender_new_mail_on_sync =
                            !this.settings.prerender_new_mail_on_sync;
                        this.persist_settings();
                        if this.settings.prerender_new_mail_on_sync {
                            this.status_note = tr(
                                this.settings.language,
                                "Auto pre-render on new mail sync enabled (warming up recent unread inbox mail)",
                                "已开启同步新邮件自动预绘制（正在后台预绘制最新未读收件箱邮件）",
                            )
                            .to_owned();
                            this.trigger_prerender_new_mail(cx);
                        } else {
                            this.prerender_generation = this.prerender_generation.saturating_add(1);
                            this.prerender_in_flight = false;
                            this.status_note = tr(
                                this.settings.language,
                                "Auto pre-render on new mail sync disabled",
                                "已关闭同步新邮件自动预绘制",
                            )
                            .to_owned();
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        this.prerender_generation = this.prerender_generation.saturating_add(1);
                        this.prerender_in_flight = false;
                        this.render_cache.clear();
                        this.precache_note = Some(
                            tr(
                                this.settings.language,
                                "Cleared pre-rendered mail tile cache from memory.",
                                "已清空内存中的邮件预绘制缓存。",
                            )
                            .to_owned(),
                        );
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.background_body_precache =
                            !this.settings.background_body_precache;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| this.run_precache_batch_now(8, cx),
                    |this, cx| {
                        this.prerender_generation = this.prerender_generation.saturating_add(1);
                        this.prerender_in_flight = false;
                        this.render_cache.clear();
                        let ok = this.vault.reclaim_idle_memory_now().unwrap_or(false);
                        this.precache_note = Some(if this.settings.language.is_zh() {
                            format!("已释放空闲内存与预绘制缓存（SQLite 压缩 + 系统回收={ok}）")
                        } else {
                            format!(
                                "Idle memory & render cache shrunk cleanly (SQLite shrink + OS reclaim={ok})"
                            )
                        });
                        cx.notify();
                    },
                    |this, cx| {
                        this.settings.auto_check_updates = !this.settings.auto_check_updates;
                        this.persist_settings();
                        cx.notify();
                    },
                    |this, cx| this.trigger_update_check(cx),
                    |this, cx| this.download_verified_update_via_dialog(cx),
                    cx,
                );
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .child(self.render_activity_rail(&p, window, cx))
                    .child(settings_el)
                    .into_any_element()
            }
            ActiveTab::Calendar => div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .child(self.render_activity_rail(&p, window, cx))
                .child(self.render_calendar_tab(&p, cx))
                .into_any_element(),
            ActiveTab::Tasks => div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .child(self.render_activity_rail(&p, window, cx))
                .child(self.render_tasks_tab(&p, cx))
                .into_any_element(),
            ActiveTab::Contacts => div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .child(self.render_activity_rail(&p, window, cx))
                .child(self.render_contacts_tab(&p, cx))
                .into_any_element(),
            ActiveTab::Gallery => div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .child(self.render_activity_rail(&p, window, cx))
                .child(crate::gallery::render_component_gallery(
                    &p,
                    self.settings.language,
                    self.density,
                    window,
                    cx,
                ))
                .into_any_element(),
            ActiveTab::SecurityCenter => {
                let sc_el = crate::security_center::render_security_center(
                    &self.security_center,
                    self.settings.language,
                    &p,
                    &self.quarantine_entries,
                    &self.ledger_entries,
                    &self.whitelist_rules,
                    &self.pgp_keys,
                    &self.smime_certs,
                    self.spam_stats,
                    &self.spam_rules,
                    self.spam_rule_kind,
                    &self.spam_rule_input,
                    self.pgp_key_note.as_ref(),
                    |this, tab, cx| {
                        this.security_center.active_tab = tab;
                        this.security_center.pending_forensic_confirm_id = None;
                        if tab == crate::security_center::SecurityCenterTab::Keys {
                            this.pgp_keys = this.vault.list_pgp_keys().unwrap_or_default();
                            this.smime_certs = this.vault.list_smime_certs().unwrap_or_default();
                            this.spam_stats =
                                this.vault.load_spam_model_stats().unwrap_or_default();
                            this.spam_rules = this.vault.list_spam_rules().unwrap_or_default();
                        }
                        cx.notify();
                    },
                    |this, att_id, cx| {
                        if this.vault.delete_quarantined_item(&att_id).unwrap_or(false) {
                            this.quarantine_entries = this
                                .vault
                                .list_quarantined_attachments()
                                .unwrap_or_default();
                            this.active_attachments =
                                load_attachment_metas(&this.vault, &this.selected_msg_id);
                            this.reload_messages_from_vault(cx);
                            this.status_note =
                                "Quarantined attachment permanently deleted.".to_owned();
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        this.security_center.forensic_mode_unlocked =
                            !this.security_center.forensic_mode_unlocked;
                        this.security_center.pending_forensic_confirm_id = None;
                        cx.notify();
                    },
                    |this, att_id, cx| {
                        this.security_center.pending_forensic_confirm_id = Some(att_id);
                        cx.notify();
                    },
                    |this, att_id, cx| this.export_quarantine_via_dialog(att_id, cx),
                    |this, cx| {
                        this.security_center.pending_forensic_confirm_id = None;
                        cx.notify();
                    },
                    |this, cat, cx| {
                        this.security_center.ledger_filter = cat;
                        cx.notify();
                    },
                    |this, cx| {
                        let _ = this.vault.clear_outbound_ledger();
                        this.ledger_entries.clear();
                        this.ledger_total_count = 0;
                        cx.notify();
                    },
                    |this, rule_id, cx| {
                        let _ = this.vault.remove_remote_whitelist(&rule_id);
                        this.whitelist_rules =
                            this.vault.list_remote_whitelist().unwrap_or_default();
                        cx.notify();
                    },
                    |this, cx| {
                        this.security_center.probe_pending = false;
                        this.security_center.engine_status =
                            this.vault.probe_security_engine_status();
                        this.security_center.sandbox_audit = this.vault.probe_sandbox_audit();
                        this.sandbox_caps.status = this.security_center.sandbox_audit.overall_status;
                        if let Some(first) = this.security_center.sandbox_audit.checks.first() {
                            this.sandbox_caps.detail = first.detail.clone();
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        let rep = this.vault.run_eicar_self_test();
                        let lang = this.settings.language;
                        let (tone, msg) = match rep.state {
                            ScanState::Infected => (
                                BadgeTone::Success,
                                if lang.is_zh() {
                                    format!(
                                        "EICAR 自检通过：{} 已检出 `{}`",
                                        rep.engine_name.as_deref().unwrap_or("扫描引擎"),
                                        rep.threat_name.as_deref().unwrap_or("EICAR")
                                    )
                                } else {
                                    format!(
                                        "EICAR self-test PASSED: {} detected `{}`",
                                        rep.engine_name.as_deref().unwrap_or("Engine"),
                                        rep.threat_name.as_deref().unwrap_or("EICAR")
                                    )
                                },
                            ),
                            ScanState::ExternalQuarantinedOrMissing => (
                                BadgeTone::Success,
                                if lang.is_zh() {
                                    format!(
                                        "EICAR 自检通过：样本已被本机实时防护（{}）拦截隔离（{}）",
                                        rep.engine_name.as_deref().unwrap_or("OS/第三方实时杀毒"),
                                        rep.detail
                                    )
                                } else {
                                    format!(
                                        "EICAR self-test PASSED: intercepted/quarantined by {} real-time protection ({})",
                                        rep.engine_name.as_deref().unwrap_or("OS/third-party AV"),
                                        rep.detail
                                    )
                                },
                            ),
                            _ => (
                                BadgeTone::Warning,
                                if lang.is_zh() {
                                    format!(
                                        "EICAR 自检未完成拦截（{:?}）：{}",
                                        rep.state, rep.detail
                                    )
                                } else {
                                    format!(
                                        "EICAR self-test did not quarantine ({:?}): {}",
                                        rep.state, rep.detail
                                    )
                                },
                            ),
                        };
                        this.security_center.eicar_self_test_report = Some((tone, msg.clone()));
                        this.status_note = msg;
                        cx.notify();
                    },
                    |this, cx| {
                        let (aid, email) = this.active_sender_account(None);
                        match this.vault.generate_account_pgp_key(&aid, &email) {
                            Ok(rec) => {
                                this.pgp_keys = this.vault.list_pgp_keys().unwrap_or_default();
                                let msg = format!(
                                    "Generated OpenPGP X25519+Ed25519 key for {} ({})",
                                    rec.email,
                                    &rec.fingerprint_hex[..16]
                                );
                                this.pgp_key_note = Some((BadgeTone::Success, msg.clone()));
                                this.status_note = msg;
                            }
                            Err(e) => {
                                this.pgp_key_note = Some((BadgeTone::Danger, e));
                            }
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        let text = cx
                            .read_from_clipboard()
                            .and_then(|item| item.text())
                            .unwrap_or_default();
                        let aid = this.active_sender_account(None).0;
                        match this.vault.import_contact_pgp_public_key(&aid, &text) {
                            Ok(rec) => {
                                this.pgp_keys = this.vault.list_pgp_keys().unwrap_or_default();
                                let msg = format!("Imported OpenPGP public key for {}", rec.email);
                                this.pgp_key_note = Some((BadgeTone::Success, msg.clone()));
                                this.status_note = msg;
                            }
                            Err(e) => {
                                this.pgp_key_note = Some((
                                    BadgeTone::Warning,
                                    format!("Clipboard armor import failed: {e}"),
                                ));
                            }
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        let aid = this.active_sender_account(None).0;
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as i64;
                        match mail_security::openpgp::generate_keypair(
                            "alice.pgp@partner.invalid",
                            now_ms,
                        )
                        .and_then(|g| this.vault.import_contact_pgp_public_key(&aid, &g.public_armor))
                        {
                            Ok(rec) => {
                                this.pgp_keys = this.vault.list_pgp_keys().unwrap_or_default();
                                let msg =
                                    format!("Imported test peer OpenPGP key for {}", rec.email);
                                this.pgp_key_note = Some((BadgeTone::Info, msg.clone()));
                                this.status_note = msg;
                            }
                            Err(e) => {
                                this.pgp_key_note = Some((BadgeTone::Danger, e));
                            }
                        }
                        cx.notify();
                    },
                    |this, armor, cx| {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(armor));
                        let msg = "Copied OpenPGP ASCII-armored public key to clipboard.".to_owned();
                        this.pgp_key_note = Some((BadgeTone::Info, msg.clone()));
                        this.status_note = msg;
                        cx.notify();
                    },
                    |this, key_id, cx| {
                        if this.vault.delete_pgp_key(&key_id).unwrap_or(false) {
                            this.pgp_keys = this.vault.list_pgp_keys().unwrap_or_default();
                            let msg = "Deleted OpenPGP key from SQLCipher keyring.".to_owned();
                            this.pgp_key_note = Some((BadgeTone::Info, msg.clone()));
                            this.status_note = msg;
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        let (aid, email) = this.active_sender_account(None);
                        match this.vault.generate_account_smime_cert(&aid, &email, &email) {
                            Ok(rec) => {
                                this.smime_certs = this.vault.list_smime_certs().unwrap_or_default();
                                let msg = format!(
                                    "Generated S/MIME 4.0 certificate for {} ({})",
                                    rec.email,
                                    &rec.fingerprint_sha256[..16]
                                );
                                this.pgp_key_note = Some((BadgeTone::Success, msg.clone()));
                                this.status_note = msg;
                            }
                            Err(e) => {
                                this.pgp_key_note = Some((BadgeTone::Danger, e));
                            }
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        let text = cx
                            .read_from_clipboard()
                            .and_then(|item| item.text())
                            .unwrap_or_default();
                        let aid = this.active_sender_account(None).0;
                        match this.vault.import_contact_smime_cert(&aid, &text) {
                            Ok(rec) => {
                                this.smime_certs = this.vault.list_smime_certs().unwrap_or_default();
                                let msg = format!("Imported S/MIME certificate for {}", rec.email);
                                this.pgp_key_note = Some((BadgeTone::Success, msg.clone()));
                                this.status_note = msg;
                            }
                            Err(e) => {
                                this.pgp_key_note = Some((
                                    BadgeTone::Warning,
                                    format!("Clipboard S/MIME PEM import failed: {e}"),
                                ));
                            }
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        let aid = this.active_sender_account(None).0;
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as i64;
                        match mail_security::smime::generate_smime_identity(
                            "alice.smime@partner.invalid",
                            "Alice S/MIME",
                            now_ms,
                        )
                        .and_then(|g| this.vault.import_contact_smime_cert(&aid, &g.cert_pem))
                        {
                            Ok(rec) => {
                                this.smime_certs = this.vault.list_smime_certs().unwrap_or_default();
                                let msg =
                                    format!("Imported test peer S/MIME cert for {}", rec.email);
                                this.pgp_key_note = Some((BadgeTone::Info, msg.clone()));
                                this.status_note = msg;
                            }
                            Err(e) => {
                                this.pgp_key_note = Some((BadgeTone::Danger, e));
                            }
                        }
                        cx.notify();
                    },
                    |this, pem, cx| {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(pem));
                        let msg = "Copied S/MIME X.509 PEM certificate to clipboard.".to_owned();
                        this.pgp_key_note = Some((BadgeTone::Info, msg.clone()));
                        this.status_note = msg;
                        cx.notify();
                    },
                    |this, cert_id, cx| {
                        if this.vault.delete_smime_cert(&cert_id).unwrap_or(false) {
                            this.smime_certs = this.vault.list_smime_certs().unwrap_or_default();
                            let msg = "Deleted S/MIME certificate from SQLCipher store.".to_owned();
                            this.pgp_key_note = Some((BadgeTone::Info, msg.clone()));
                            this.status_note = msg;
                        }
                        cx.notify();
                    },
                    |this, cx| {
                        if this.vault.reset_spam_model().is_ok() {
                            this.spam_stats =
                                this.vault.load_spam_model_stats().unwrap_or_default();
                            let msg = "Reset local Bayesian spam model weights.".to_owned();
                            this.pgp_key_note = Some((BadgeTone::Info, msg.clone()));
                            this.status_note = msg;
                        }
                        cx.notify();
                    },
                    |this, kind, cx| {
                        this.spam_rule_kind = kind;
                        cx.notify();
                    },
                    |this, win, cx| this.add_spam_rule_from_input(Some(win), cx),
                    |this, rule_id, cx| this.delete_spam_rule_by_id(&rule_id, cx),
                    |this, cx| this.export_compliance_audit_via_dialog(cx),
                    cx,
                );
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .child(self.render_activity_rail(&p, window, cx))
                    .child(sc_el)
                    .into_any_element()
            }
            ActiveTab::Inbox => {
                let shell_weak = cx.entity().downgrade();
                let pane_layout = self.settings.reading_pane_layout;
                let rail = self.render_activity_rail(&p, window, cx);

                if bp == ResponsiveBreakpoint::S {
                    let show_reader_only = self.small_pane_mode == SmallViewportMode::Reader
                        && pane_layout != ReadingPaneLayout::Off
                        && self.current_message().is_some();
                    let list_w = (vp_w - f32::from(LAYOUT.activity_rail_width) * p.ui_scale).max(280.0);
                    let single_col = if show_reader_only {
                        self.render_reader_pane(&p, true, cx)
                    } else {
                        self.render_message_list(&p, &visible_indices, list_w, window, cx)
                            .into_any_element()
                    };
                    div()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .relative()
                        .flex()
                        .child(rail)
                        .child(div().flex_1().min_w_0().h_full().child(single_col))
                        .when(self.show_sidebar, |d| {
                            d.child(
                                div()
                                    .id("m-sidebar-drawer-small")
                                    .absolute()
                                    .occlude()
                                    .top(px(0.0))
                                    .bottom(px(0.0))
                                    .left(p.sp(f32::from(LAYOUT.activity_rail_width)))
                                    .w(p.sp(eff_sidebar_w))
                                    .bg(p.sidebar)
                                    .border_r_1()
                                    .border_color(p.border_strong)
                                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_mouse_down(gpui::MouseButton::Right, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .child(self.render_sidebar(&p, cx)),
                            )
                        })
                        .into_any_element()
                } else {
                    let show_inline_sidebar =
                        matches!(bp, ResponsiveBreakpoint::Xl | ResponsiveBreakpoint::L)
                            && self.show_sidebar;
                    let show_drawer_sidebar = bp == ResponsiveBreakpoint::M && self.show_sidebar;

                    let main_split = match pane_layout {
                        ReadingPaneLayout::Right => {
                            let list_el = self.render_message_list(
                                &p,
                                &visible_indices,
                                eff_list_w * p.ui_scale,
                                window,
                                cx,
                            );
                            let reader_el = self.render_reader_pane(&p, false, cx);
                            h_resizable("tmail-inbox-hsplit-right")
                                .on_resize(move |state, _window, cx| {
                                    let sizes = state.read(cx).sizes().clone();
                                    let _ = shell_weak.update(cx, |this, cx| {
                                        this.handle_horizontal_pane_resize(&sizes, bp, cx);
                                    });
                                })
                                .child(
                                    resizable_panel()
                                        .visible(show_inline_sidebar)
                                        .size(p.sp(eff_sidebar_w))
                                        .size_range(p.sp(200.0)..p.sp(320.0))
                                        .fixed()
                                        .child(self.render_sidebar(&p, cx)),
                                )
                                .child(
                                    resizable_panel()
                                        .size(p.sp(eff_list_w))
                                        .size_range(p.sp(300.0)..p.sp(480.0))
                                        .fixed()
                                        .child(list_el),
                                )
                                .child(
                                    resizable_panel()
                                        .size_range(p.sp(360.0)..px(10000.0))
                                        .child(reader_el),
                                )
                                .into_any_element()
                        }
                        ReadingPaneLayout::Bottom => {
                            let avail_right_w = (vp_w
                                - p.sp(f32::from(LAYOUT.activity_rail_width)).to_f64() as f32
                                - if show_inline_sidebar {
                                    eff_sidebar_w * p.ui_scale
                                } else {
                                    0.0
                                })
                            .max(320.0);
                            let list_el =
                                self.render_message_list(&p, &visible_indices, avail_right_w, window, cx);
                            let reader_el = self.render_reader_pane(&p, false, cx);
                            let v_split = v_resizable("tmail-inbox-vsplit-bottom")
                                .child(
                                    resizable_panel()
                                        .size(p.sp(260.0))
                                        .size_range(p.sp(180.0)..p.sp(520.0))
                                        .child(list_el),
                                )
                                .child(
                                    resizable_panel()
                                        .size_range(p.sp(200.0)..px(10000.0))
                                        .child(reader_el),
                                );
                            h_resizable("tmail-inbox-hsplit-bottom")
                                .on_resize(move |state, _window, cx| {
                                    let sizes = state.read(cx).sizes().clone();
                                    let _ = shell_weak.update(cx, |this, cx| {
                                        this.handle_horizontal_pane_resize(&sizes, bp, cx);
                                    });
                                })
                                .child(
                                    resizable_panel()
                                        .visible(show_inline_sidebar)
                                        .size(p.sp(eff_sidebar_w))
                                        .size_range(p.sp(200.0)..p.sp(320.0))
                                        .fixed()
                                        .child(self.render_sidebar(&p, cx)),
                                )
                                .child(resizable_panel().child(v_split))
                                .into_any_element()
                        }
                        ReadingPaneLayout::Off => {
                            let avail_right_w = (vp_w
                                - p.sp(f32::from(LAYOUT.activity_rail_width)).to_f64() as f32
                                - if show_inline_sidebar {
                                    eff_sidebar_w * p.ui_scale
                                } else {
                                    0.0
                                })
                            .max(320.0);
                            let list_el =
                                self.render_message_list(&p, &visible_indices, avail_right_w, window, cx);
                            h_resizable("tmail-inbox-hsplit-off")
                                .on_resize(move |state, _window, cx| {
                                    let sizes = state.read(cx).sizes().clone();
                                    let _ = shell_weak.update(cx, |this, cx| {
                                        this.handle_horizontal_pane_resize(&sizes, bp, cx);
                                    });
                                })
                                .child(
                                    resizable_panel()
                                        .visible(show_inline_sidebar)
                                        .size(p.sp(eff_sidebar_w))
                                        .size_range(p.sp(200.0)..p.sp(320.0))
                                        .fixed()
                                        .child(self.render_sidebar(&p, cx)),
                                )
                                .child(resizable_panel().child(list_el))
                                .into_any_element()
                        }
                    };

                    div()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .relative()
                        .flex()
                        .child(rail)
                        .child(div().flex_1().min_w_0().h_full().child(main_split))
                        .when(show_drawer_sidebar, |d| {
                            d.child(
                                div()
                                    .id("m-sidebar-drawer-med")
                                    .absolute()
                                    .occlude()
                                    .top(px(0.0))
                                    .bottom(px(0.0))
                                    .left(p.sp(f32::from(LAYOUT.activity_rail_width)))
                                    .w(p.sp(eff_sidebar_w))
                                    .bg(p.sidebar)
                                    .border_r_1()
                                    .border_color(p.border_strong)
                                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_mouse_down(gpui::MouseButton::Right, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .child(self.render_sidebar(&p, cx)),
                            )
                        })
                        .into_any_element()
                }
            }
        };

        let reauth_acct = self
            .accounts
            .iter()
            .find(|a| a.sync_state == AccountSyncState::NeedsReauth);
        let offline_acct = self
            .accounts
            .iter()
            .find(|a| a.sync_state == AccountSyncState::Offline);

        div()
            .id("tmail-shell-root")
            .track_focus(&self.focus_handle)
            .capture_key_down(cx.listener(Self::capture_key_down))
            .on_key_down(cx.listener(Self::handle_key_down))
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(p.reader)
            .text_color(p.text_primary)
            .child(self.render_title_bar(&p, cx))
            .when(
                !self.settings.onboarding_dismissed && self.active_tab == ActiveTab::Inbox,
                |d| d.child(self.render_onboarding_banner(&p, cx)),
            )
            .when(self.wizard.open, |d| {
                d.child(crate::account_wizard::render_account_wizard_drawer(
                    &self.wizard,
                    self.settings.language,
                    &self.wizard_inputs,
                    &p,
                    cx,
                ))
            })
            .when(self.show_ledger_popover, |d| {
                d.child(self.render_ledger_drawer(&p, cx))
            })
            .when(self.show_account_switcher, |d| {
                let mut rows_col = div()
                    .id("account-switcher-dropdown")
                    .px(p.sp(12.0))
                    .py(p.sp(8.0))
                    .bg(p.raised)
                    .border_b_1()
                    .border_color(p.border_strong)
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_tertiary)
                            .child(tr(self.settings.language, "Switch Account:", "切换账户：")),
                    )
                    .child({
                        let all_active = self.active_account_id.is_none()
                            && self.active_folder_id.eq_ignore_ascii_case("inbox");
                        div()
                            .id("acct-switch-all")
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(if all_active { p.selected } else { p.subtle_fill })
                            .border_1()
                            .border_color(if all_active { p.accent } else { p.border_subtle })
                            .text_size(p.sp(11.5))
                            .text_color(if all_active { p.accent } else { p.text_primary })
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_account_switcher = false;
                                this.select_account_scope(None, cx);
                            }))
                            .child(tr(self.settings.language, "All Accounts (Unified)", "全部账户（统一视图）"))
                    });
                for (aidx, acct) in self.accounts.iter().enumerate() {
                    let is_act = self.active_account_id.as_deref() == Some(acct.id.as_str());
                    let aid = acct.id.clone();
                    let swatch = p.account_color(usize::from(acct.color_index));
                    rows_col = rows_col.child(
                        div()
                            .id(("acct-switch-item", aidx))
                            .px(p.sp(8.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(if is_act { p.selected } else { p.subtle_fill })
                            .border_1()
                            .border_color(if is_act { p.accent } else { p.border_subtle })
                            .flex()
                            .items_center()
                            .gap(p.sp(6.0))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.show_account_switcher = false;
                                this.select_account_scope(Some(aid.clone()), cx);
                            }))
                            .child(div().size(p.sp(8.0)).rounded(p.r_pill).bg(swatch))
                            .child(
                                div()
                                    .text_size(p.sp(11.5))
                                    .text_color(if is_act { p.accent } else { p.text_primary })
                                    .child(format!("{} ({})", acct.label, acct.email)),
                            ),
                    );
                }
                d.child(rows_col)
            })
            .when_some(reauth_acct.cloned(), |d, acct| {
                let email = acct.email.clone();
                let acct_for_reauth = acct.clone();
                let reauth_lang = self.settings.language;
                d.child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(p.sp(8.0))
                        .pr(p.sp(12.0))
                        .bg(p.raised)
                        .border_b_1()
                        .border_color(p.border_subtle)
                        .child(div().flex_1().child(crate::gallery::render_fail_closed_banner(
                            &p,
                            tr(
                                reauth_lang,
                                "Account Login / Authorization Needed",
                                "账户登录认证失败或需要重新授权",
                            ),
                            &if reauth_lang.is_zh() {
                                format!("`{email}` 登录认证未通过：请检查密码/授权码，或在 OAuth2 账户中重新授权。")
                            } else {
                                format!(
                                    "Authentication failed for `{email}`: verify App Password / credentials or re-authorize OAuth2."
                                )
                            },
                            BadgeTone::Warning,
                        )))
                        .child(
                            div()
                                .id("btn-banner-reauth")
                                .px(p.sp(10.0))
                                .py(p.sp(4.0))
                                .rounded(p.r_md)
                                .bg(p.accent)
                                .text_size(p.sp(11.0))
                                .text_color(p.text_on_accent)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let ep = this
                                        .vault
                                        .get_account_endpoint(&acct_for_reauth.id)
                                        .ok()
                                        .flatten();
                                    this.wizard.open_for_reauth(&acct_for_reauth, ep.as_ref());
                                    this.sync_wizard_inputs(window, cx);
                                    cx.notify();
                                }))
                                .child(tr(self.settings.language, "Re-authorize", "重新授权")),
                        ),
                )
            })
            .when(reauth_acct.is_none() && offline_acct.is_some(), |d| {
                let lang = self.settings.language;
                let email = offline_acct.map(|a| a.email.as_str()).unwrap_or("");
                let last_err = offline_acct
                    .and_then(|a| {
                        self.sync_cursors
                            .iter()
                            .find(|c| c.account_id == a.id)
                            .and_then(|c| c.last_error.as_deref())
                    })
                    .filter(|s| !s.trim().is_empty());
                let detail = if let Some(err) = last_err {
                    if lang.is_zh() {
                        format!("无法连接 `{email}`：{err}；后台正在自动重试恢复，本地离线操作已安全排队。")
                    } else {
                        format!("Cannot reach `{email}`: {err}; auto-reconnect is retrying in background and local offline actions remain queued.")
                    }
                } else if lang.is_zh() {
                    format!("无法连接 `{email}`；后台正在自动重试恢复，本地离线操作已安全排队。")
                } else {
                    format!("Cannot reach `{email}`; auto-reconnect is retrying in background and local offline actions remain queued.")
                };
                d.child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(p.sp(8.0))
                        .pr(p.sp(12.0))
                        .bg(p.raised)
                        .border_b_1()
                        .border_color(p.border_subtle)
                        .child(div().flex_1().child(crate::gallery::render_fail_closed_banner(
                            &p,
                            tr(
                                lang,
                                "Offline · Showing Encrypted Local Cache",
                                "离线 · 正在显示本地加密缓存",
                            ),
                            &detail,
                            BadgeTone::Neutral,
                        )))
                        .child(
                            div()
                                .id("btn-banner-reconnect")
                                .px(p.sp(10.0))
                                .py(p.sp(4.0))
                                .rounded(p.r_md)
                                .bg(p.accent)
                                .text_size(p.sp(11.0))
                                .text_color(p.text_on_accent)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.trigger_multi_account_sync(cx);
                                    cx.notify();
                                }))
                                .child(tr(lang, "Reconnect Now", "立即重连")),
                        ),
                )
            })
            .when(!self.security_center.probe_pending && self.sandbox_caps.status != SandboxStatus::Enforced, |d| {
                let lang = self.settings.language;
                d.child(crate::gallery::render_fail_closed_banner(
                    &p,
                    tr(
                        lang,
                        "Global Fail-Closed Mode: HTML Content Worker Sandbox Unavailable",
                        "全局安全降级模式：HTML 内容渲染沙箱不可用",
                    ),
                    &self.sandbox_caps.detail,
                    BadgeTone::Warning,
                ))
            })
            .child(body)
            .when(self.show_about_modal, |d| {
                d.child(self.render_about_modal(&p, cx))
            })
            .when_some(self.raw_source_modal.clone(), |d, (subj, raw, trunc)| {
                d.child(self.render_raw_source_modal(&p, &subj, &raw, trunc, cx))
            })
            .when_some(self.pending_save_confirm.clone(), |d, req| {
                d.child(self.render_save_attachment_confirm_modal(&p, &req, cx))
            })
            .when_some(self.open_check_modal.clone(), |d, modal| {
                d.child(self.render_open_check_modal(&p, &modal, cx))
            })
            .when(self.v29.snapshots_modal_open, |d| {
                d.child(self.render_backup_snapshots_modal(&p, cx))
            })
            .when(self.v29.reset_settings_confirm_open, |d| {
                d.child(self.render_reset_settings_modal(&p, cx))
            })
            .when(self.v29.factory_reset_modal_open, |d| {
                d.child(self.render_factory_reset_modal(&p, cx))
            })
            .when_some(self.confirm_link_target.clone(), |d, target| {
                d.child(self.render_link_confirm_modal(&p, &target, cx))
            })
            .when_some(self.undo_action_toast.clone(), |d, toast| {
                d.child(self.render_undo_action_toast(&p, toast, cx))
            })
            .when(self.command_palette.open, |d| {
                d.child(self.render_command_palette_overlay(&p, cx))
            })
            .when_some(self.pending_undo_outbound.clone(), |d, out_toast| {
                d.child(self.render_undo_send_toast(&p, out_toast, cx))
            })
    }
}

/// Builds `TmailShell` entity mounted inside `VaultGateHost`.
pub fn build_shell_entity<V: 'static>(
    initial_gallery: bool,
    cli_high_contrast: bool,
    persist_window_bounds: bool,
    vault: LocalMailVault,
    on_lock_vault: Option<LockVaultCallback>,
    window: &mut Window,
    cx: &mut Context<V>,
) -> Entity<TmailShell> {
    cx.new(|cx| {
        TmailShell::new(
            initial_gallery,
            cli_high_contrast,
            persist_window_bounds,
            vault,
            on_lock_vault,
            window,
            cx,
        )
    })
}

pub(crate) fn collect_known_contact_domains_fast_for(
    vault: &LocalMailVault,
    accounts: &[AccountRecord],
    active_account_id: Option<&str>,
) -> HashSet<String> {
    let mut domains = HashSet::new();
    if let Some(aid) = active_account_id {
        if let Ok(set) = vault.list_known_contact_domains_fast(aid) {
            domains.extend(set);
        }
    } else {
        for acct in accounts {
            if let Ok(set) = vault.list_known_contact_domains_fast(&acct.id) {
                domains.extend(set);
            }
        }
    }
    domains
}

pub(crate) fn collect_known_contact_domains_for(
    vault: &LocalMailVault,
    accounts: &[AccountRecord],
    active_account_id: Option<&str>,
) -> HashSet<String> {
    let mut domains = HashSet::new();
    if let Some(aid) = active_account_id {
        if let Ok(set) = vault.list_known_contact_domains(aid) {
            domains.extend(set);
        }
    } else {
        for acct in accounts {
            if let Ok(set) = vault.list_known_contact_domains(&acct.id) {
                domains.extend(set);
            }
        }
    }
    domains
}

pub(crate) fn message_belongs_to_active_view(
    msg: &MessageRecord,
    active_account_id: Option<&str>,
    folder_filter: Option<&str>,
    folders: &[FolderRecord],
) -> bool {
    if let Some(aid) = active_account_id {
        if msg.account_id != aid {
            return false;
        }
    }
    if let Some(fid) = folder_filter {
        if active_account_id.is_none() && fid.eq_ignore_ascii_case("inbox") {
            return msg.folder_id.eq_ignore_ascii_case("inbox")
                || folders.iter().any(|f| {
                    f.id == msg.folder_id && f.kind == mail_core::presentation::FolderKind::Inbox
                });
        }
        return msg.folder_id == fid;
    }
    true
}

pub(crate) fn sender_matches_known_domains(
    sender_address: &str,
    known_domains: &HashSet<String>,
) -> bool {
    sender_address
        .rsplit_once('@')
        .is_some_and(|(_, domain)| known_domains.contains(&domain.trim().to_ascii_lowercase()))
}

pub(crate) fn load_attachment_metas(vault: &LocalMailVault, message_id: &str) -> Vec<AttachmentMeta> {
    vault
        .list_attachments(message_id)
        .unwrap_or_default()
        .into_iter()
        .map(attachment_to_meta)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_contact_domain_filter_and_rfc5322_preview_work() {
        let mut domains = HashSet::new();
        domains.insert("flectar.dev".to_owned());
        assert!(sender_matches_known_domains("elena@FLECTAR.DEV", &domains));
        assert!(!sender_matches_known_domains("stranger@unknown.invalid", &domains));

        let raw = b"From: alice@example.com\r\nSubject: Hello\x07\r\n\r\nBody line";
        let headers = extract_rfc5322_header_block(raw, MAX_RAW_HEADER_CHARS);
        assert!(headers.contains("From: alice@example.com"));
        assert!(!headers.contains('\x07'));
        assert!(!headers.contains("Body line"));

        let (preview, truncated) = format_raw_eml_preview(raw, 20);
        assert!(truncated);
        assert!(!preview.is_empty());
        assert!(!preview.contains('\x07'));

        assert_eq!(sanitize_suggested_filename("../\u{202E}evil/invoice.pdf"), "evilinvoice.pdf");
        assert_eq!(infer_local_attachment_mime("report.bin", b"%PDF-1.7\n"), "application/pdf");

        // Regression test: older selected messages beyond top-200 stay open across background sync
        // refreshes when they still belong to Unified Inbox, single folder, or cross-folder search,
        // and reset when moved out or switching accounts.
        let folders = vec![
            FolderRecord {
                id: "gm:INBOX".to_owned(),
                account_id: "gm".to_owned(),
                remote_name: "INBOX".to_owned(),
                label: "Inbox".to_owned(),
                kind: mail_core::presentation::FolderKind::Inbox,
                uid_validity: 1,
                uid_next: 100,
                highest_modseq: 1,
                unread_count: 0,
                total_count: 0,
            },
            FolderRecord {
                id: "gm:Trash".to_owned(),
                account_id: "gm".to_owned(),
                remote_name: "Trash".to_owned(),
                label: "Trash".to_owned(),
                kind: mail_core::presentation::FolderKind::Trash,
                uid_validity: 1,
                uid_next: 10,
                highest_modseq: 1,
                unread_count: 0,
                total_count: 0,
            },
        ];
        let older_inbox_msg = MessageRecord {
            id: "gm:INBOX-uid-42".to_owned(),
            account_id: "gm".to_owned(),
            folder_id: "gm:INBOX".to_owned(),
            uid: Some(42),
            gm_msgid: None,
            gm_thrid: None,
            message_id: None,
            in_reply_to: None,
            references_header: None,
            thread_id: "thr-42".to_owned(),
            subject: "Old mail".to_owned(),
            sender_name: "Bob".to_owned(),
            sender_address: "bob@example.invalid".to_owned(),
            recipients_json: "[]".to_owned(),
            date_epoch_ms: 1,
            time_label: "2025".to_owned(),
            date_group: "Earlier".to_owned(),
            preview: String::new(),
            tags_json: "[]".to_owned(),
            spf_pass: false,
            dkim_pass: false,
            dmarc_pass: false,
            unread: false,
            starred: false,
            has_attachments: false,
            phishing_warning: false,
            scan_state: None,
            mime_plan_version: 1,
            mime_plan_json: None,
            raw_blob_uuid: None,
            reparse_version: 1,
        };
        assert!(message_belongs_to_active_view(&older_inbox_msg, None, Some("inbox"), &folders));
        assert!(message_belongs_to_active_view(&older_inbox_msg, Some("gm"), Some("gm:INBOX"), &folders));
        assert!(message_belongs_to_active_view(&older_inbox_msg, None, None, &folders));
        assert!(!message_belongs_to_active_view(&older_inbox_msg, Some("qq"), Some("qq:INBOX"), &folders));
        assert!(!message_belongs_to_active_view(&older_inbox_msg, Some("gm"), Some("gm:Trash"), &folders));
        let mut trashed = older_inbox_msg;
        trashed.folder_id = "gm:Trash".to_owned();
        assert!(!message_belongs_to_active_view(&trashed, None, Some("inbox"), &folders));
    }

    #[test]
    fn rendered_mail_cache_enforces_lru_and_skips_errors() {
        use mail_core::{PixelFormat, RenderStage};
        use mail_core::ipc::{Stage1Summary, Stage2Result};

        let make_res = |req_id: u64, err: Option<&str>| WorkerRenderResult {
            sandbox: SandboxStatus::Enforced,
            sandbox_detail: "ok".to_owned(),
            stage1: Stage1Summary {
                request_id: req_id,
                subject: "Subj".to_owned(),
                from_display: "Alice".to_owned(),
                from_address: "alice@example.invalid".to_owned(),
                plain_text: "hello".to_owned(),
                has_html: true,
                attachments: Vec::new(),
                remote_resource_count: 0,
                remote_image_urls: Vec::new(),
            },
            stage2: Stage2Result {
                request_id: req_id,
                stage: RenderStage::SanitizedHtmlTiles,
                document_height_px: 100,
                pixel_format: PixelFormat::Bgra8,
                tiles: Vec::new(),
                links: Vec::new(),
                text_boxes: Vec::new(),
            },
            tiles: Vec::new(),
            worker_error: err.map(|s| s.to_owned()),
            circuit_tripped: false,
        };
        let key = |id: &str| RenderCacheKey {
            message_id: id.to_owned(),
            viewport_width_px: 720,
            scale_factor_milli: 1000,
            dark_mode_adapt: false,
            remote_images_fingerprint: 0,
        };

        let mut cache = RenderedMailCache::new(2, 10 * 1024 * 1024);
        assert!(!cache.insert(key("err"), make_res(0, Some("boom"))));
        assert_eq!(cache.len(), 0);

        assert!(cache.insert(key("m1"), make_res(1, None)));
        assert!(cache.insert(key("m2"), make_res(2, None)));
        // Touch m1 so m2 becomes oldest LRU.
        assert!(cache.get_mut(&key("m1")).is_some());
        assert!(cache.insert(key("m3"), make_res(3, None)));

        assert_eq!(cache.len(), 2);
        assert!(cache.contains(&key("m1")));
        assert!(!cache.contains(&key("m2")));
        assert!(cache.contains(&key("m3")));

        cache.clear();
        assert_eq!(cache.len(), 0);
    }
}
