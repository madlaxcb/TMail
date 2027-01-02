use super::{
    ActiveTab, DraggedMessages, FocusRegion, MAX_LOCAL_ATTACHMENT_BYTES,
    AttachmentOpenCheckModalState, MAX_RAW_EML_PREVIEW_BYTES, PendingAttachmentActionKind,
    PendingSaveConfirmation, QuickFilter, SmallViewportMode, TmailShell,
    can_drop_messages_to_folder, collect_known_contact_domains_fast_for,
    collect_known_contact_domains_for,
    compute_shift_selection_range, extract_selected_text_boxes_text, format_raw_eml_preview,
    infer_local_attachment_mime, load_attachment_metas, push_capped_message_tab,
    sanitize_suggested_filename, sender_matches_known_domains,
};
use crate::command_palette::{PaletteCommandKind, build_filtered_palette_items};
use crate::composer::ComposerState;
use crate::theme::{TmailPalette, apply_theme_config_scaled};
use crate::worker_client::{RenderJobInput, WorkerSupervisor};
use gpui::{
    AnyElement, ClipboardItem, Context, Focusable as _, InteractiveElement, IntoElement as _,
    KeyDownEvent, ParentElement, PathPromptOptions, Pixels, StatefulInteractiveElement, Styled,
    Window, WindowBounds, div,
};
use gpui_component::WindowExt as _;
use mail_app_host::storage_bridge::{ComposeAttachmentInput, LocalMailVault};
use mail_core::ScanState;
use mail_core::domain::{
    MessageRecord, PendingActionKind, ReadingPaneLayout, SpamRuleKind, ThemePreference,
    clamp_list_width_px, clamp_sidebar_width_px, clamp_window_height_px, clamp_window_width_px,
    step_ui_zoom_percent,
};
use mail_core::presentation::{
    ActionId, BadgeTone, ResponsiveBreakpoint, resolve_shortcut_action, tr,
};
use mail_platform::{SandboxCapabilities, reclaim_idle_heap};
use mail_protocol::AnonymousOutboundPolicy;
use mail_protocol::sync_engine::IdleWatchOutcome;
use mail_protocol::updater::{UpdateCheckVerdict, select_platform_artifact};
use mail_security::attachment_policy::ForwardAttachmentDecision;
use mail_security::scanner::{ScannerConfig, scan_attachment_bytes};
use mail_storage::crypto::Zeroizing;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

impl TmailShell {
    /// Unified entry point for switching between Unified Inbox (`None`) and a single account (`Some(id)`).
    pub(crate) fn select_account_scope(
        &mut self,
        account_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.active_tab = ActiveTab::Inbox;
        self.server_matched_uids = None;
        self.active_tag_filter = None;
        match account_id {
            None => {
                self.active_account_id = None;
                self.active_folder_id = "inbox".to_owned();
            }
            Some(aid) => {
                self.active_account_id = Some(aid.clone());
                if let Some(inbox_fid) = self
                    .folders
                    .iter()
                    .find(|f| {
                        f.account_id == aid
                            && f.kind == mail_core::presentation::FolderKind::Inbox
                    })
                    .or_else(|| self.folders.iter().find(|f| f.account_id == aid))
                    .map(|f| f.id.clone())
                {
                    self.active_folder_id = inbox_fid;
                }
                if let Ok(mut sup) = self.supervisor.lock() {
                    sup.ensure_account_isolation(&aid);
                }
            }
        }
        self.reload_messages_from_vault(cx);
        cx.notify();
    }

    /// Opens Settings immediately and lazily computes storage/blob disk stats in the background.
    pub(crate) fn open_settings_tab(&mut self, cx: &mut Context<Self>) {
        self.active_tab = ActiveTab::Settings;
        self.schedule_idle_reclaim(cx);
        if !self.settings_storage_loaded && !self.settings_storage_loading {
            self.refresh_settings_storage_async(cx);
        }
        cx.notify();
    }

    /// P1 startup task: loads the initial virtual-list page, total count, top 200 records,
    /// and first message attachment metadata asynchronously on a WAL read-only connection.
    pub(crate) fn start_initial_mailbox_load(&mut self, cx: &mut Context<Self>) {
        let spec = self.build_message_list_query_spec();
        let _ = self.vlist.set_query(spec.clone());
        self.vlist.total_refresh_in_flight = true;
        let gen = self.vlist.query_generation;
        let vault = self.vault.clone();
        let page_size = super::virtual_mailbox::VIRTUAL_PAGE_SIZE;
        let list_limit = self.message_list_limit;
        let folder_id = self.active_folder_id.clone();

        let task = cx.background_executor().spawn(async move {
            let total = vault.count_messages_filtered(&spec).unwrap_or(0);
            let page0 = if total > 0 {
                vault
                    .fetch_message_page(&spec, 0, page_size)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let messages = vault
                .search_messages(None, Some(&folder_id), "", list_limit)
                .unwrap_or_default();
            let first_attachments = messages
                .first()
                .map(|m| load_attachment_metas(&vault, &m.id))
                .unwrap_or_default();
            (total, page0, messages, first_attachments)
        });

        cx.spawn(async move |this, cx| {
            let (total, page0, messages, first_attachments) = task.await;
            let _ = this.update(cx, |shell, cx| {
                if shell.vlist.query_generation != gen {
                    return;
                }
                shell.vlist.total_refresh_in_flight = false;
                shell.vlist.total_rows = total;
                if total > 0 {
                    shell.vlist.insert_page(gen, 0, page0);
                } else {
                    shell.vlist.pages_lru.clear();
                }
                if shell.messages.is_empty() && !messages.is_empty() {
                    shell.messages = messages;
                }
                if shell.selected_msg_id.is_empty() {
                    if let Some(first_id) = shell.messages.first().map(|m| m.id.clone()) {
                        shell.selected_msg_id = first_id;
                        shell.active_attachments = first_attachments;
                        shell.dispatch_selected_render(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// P2 single sequential background hydration task: loads secondary SQL metadata,
    /// performs one-time `account_sender_domains` backfill, and runs AV/sandbox/Thunderbird probes
    /// without saturating CPU cores or competing for the SQLite write lock.
    pub(crate) fn start_deferred_startup_hydration(&mut self, cx: &mut Context<Self>) {
        let vault = self.vault.clone();
        let accounts = self.accounts.clone();
        let pim_tz = self.pim.tz_offset_secs;
        let pim_year = self.pim.cal_year;
        let pim_month = self.pim.cal_month;

        let task = cx.background_executor().spawn(async move {
            let saved_drafts = vault.list_drafts(None).unwrap_or_default();
            let ledger_entries = vault.recent_ledger_entries(100).unwrap_or_default();
            let ledger_total_count = vault
                .count_ledger_entries()
                .unwrap_or(ledger_entries.len() as u64);
            let whitelist_rules = vault.list_remote_whitelist().unwrap_or_default();
            let quarantine_entries = vault.list_quarantined_attachments().unwrap_or_default();
            let pgp_keys = vault.list_pgp_keys().unwrap_or_default();
            let smime_certs = vault.list_smime_certs().unwrap_or_default();
            let spam_stats = vault.load_spam_model_stats().unwrap_or_default();
            let spam_rules = vault.list_spam_rules().unwrap_or_default();
            let sync_cursors = vault.list_sync_cursors().unwrap_or_default();
            let sync_failures = vault.list_sync_failures(None, 50).unwrap_or_default();
            let account_identities: HashMap<String, mail_core::domain::AccountIdentityRecord> =
                vault
                    .list_account_identities()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|r| (r.account_id.clone(), r))
                    .collect();
            let mail_filter_rules = vault.list_mail_filter_rules().unwrap_or_default();
            let pim_snap =
                super::pim_actions::hydrate_pim_snapshot(&vault, pim_tz, pim_year, pim_month);

            let _ = vault.ensure_sender_domains_backfilled();
            let known_domains = collect_known_contact_domains_fast_for(&vault, &accounts, None);

            let engine_status = vault.probe_security_engine_status();
            let sandbox_audit = vault.probe_sandbox_audit();
            let tb_profiles = vault.discover_thunderbird_profiles();

            (
                saved_drafts,
                ledger_entries,
                ledger_total_count,
                whitelist_rules,
                quarantine_entries,
                pgp_keys,
                smime_certs,
                spam_stats,
                spam_rules,
                sync_cursors,
                sync_failures,
                account_identities,
                mail_filter_rules,
                pim_snap,
                known_domains,
                engine_status,
                sandbox_audit,
                tb_profiles,
            )
        });

        cx.spawn(async move |this, cx| {
            let (
                saved_drafts,
                ledger_entries,
                ledger_total_count,
                whitelist_rules,
                quarantine_entries,
                pgp_keys,
                smime_certs,
                spam_stats,
                spam_rules,
                sync_cursors,
                sync_failures,
                account_identities,
                mail_filter_rules,
                pim_snap,
                known_domains,
                engine_status,
                sandbox_audit,
                tb_profiles,
            ) = task.await;
            let _ = this.update(cx, |shell, cx| {
                if shell.saved_drafts.is_empty() {
                    shell.saved_drafts = saved_drafts;
                }
                if shell.ledger_entries.is_empty() {
                    shell.ledger_entries = ledger_entries;
                    shell.ledger_total_count = ledger_total_count;
                }
                if shell.whitelist_rules.is_empty() {
                    shell.whitelist_rules = whitelist_rules;
                }
                if shell.quarantine_entries.is_empty() {
                    shell.quarantine_entries = quarantine_entries;
                }
                if shell.pgp_keys.is_empty() {
                    shell.pgp_keys = pgp_keys;
                }
                if shell.smime_certs.is_empty() {
                    shell.smime_certs = smime_certs;
                }
                if shell.spam_stats.total_ham_docs == 0 && shell.spam_stats.total_spam_docs == 0 {
                    shell.spam_stats = spam_stats;
                }
                if shell.spam_rules.is_empty() {
                    shell.spam_rules = spam_rules;
                }
                if shell.sync_cursors.is_empty() {
                    shell.sync_cursors = sync_cursors;
                }
                if shell.sync_failures.is_empty() {
                    shell.sync_failures = sync_failures;
                }
                if shell.account_identities.is_empty() {
                    shell.account_identities = account_identities;
                }
                if shell.mail_filter_rules.is_empty() {
                    shell.mail_filter_rules = mail_filter_rules;
                }
                if shell.pim.cal_events.is_empty()
                    && shell.pim.cal_year == pim_year
                    && shell.pim.cal_month == pim_month
                {
                    shell.pim.cal_events = pim_snap.cal_events;
                }
                if shell.pim.tasks.is_empty() && shell.pim.task_filter_counts == [0; 6] {
                    shell.pim.tasks = pim_snap.tasks;
                    shell.pim.task_filter_counts = pim_snap.task_filter_counts;
                }
                if shell.pim.contacts.is_empty() {
                    shell.pim.contacts = pim_snap.contacts;
                }
                if shell.pim.known_contact_emails.is_empty() {
                    shell.pim.known_contact_emails = pim_snap.known_contact_emails;
                }
                shell.known_contact_domains.extend(known_domains);
                if shell.filter == QuickFilter::Contacts {
                    shell.refresh_vlist_query(cx);
                }
                if shell.security_center.probe_pending {
                    shell.security_center.probe_pending = false;
                    shell.security_center.engine_status = engine_status;
                    shell.security_center.sandbox_audit = sandbox_audit;
                    shell.sandbox_caps.status = shell.security_center.sandbox_audit.overall_status;
                    if let Some(first) = shell.security_center.sandbox_audit.checks.first() {
                        shell.sandbox_caps.detail = first.detail.clone();
                    }
                }
                if shell.tb_detected_profiles.is_empty() {
                    shell.tb_detected_profiles = tb_profiles;
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Delays background IDLE, bulk sync, and update checks by 500ms so first-frame paint
    /// and the initial mailbox read complete with zero disk/CPU contention.
    pub(crate) fn schedule_startup_background_sync(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(500))
                .await;
            let _ = this.update(cx, |shell, cx| {
                if shell.settings.auto_sync_idle {
                    shell.restart_idle_watcher(cx);
                }
                if shell.settings.full_background_sync
                    && !shell.configured_endpoint_accounts.is_empty()
                {
                    shell.start_or_resume_bulk_sync_for_active(false, cx);
                }
                if shell.settings.auto_check_updates
                    && !shell.settings.update_manifest_url.trim().is_empty()
                {
                    shell.trigger_update_check(cx);
                }
            });
        })
        .detach();
    }

    pub(crate) fn reload_messages_from_vault(&mut self, cx: &mut Context<Self>) {
        let folder_filter = if self.search_query.trim().is_empty() {
            Some(self.active_folder_id.as_str())
        } else {
            None
        };
        let same_view_query = self.vlist.query_spec == self.build_message_list_query_spec();
        self.known_contact_domains = collect_known_contact_domains_fast_for(
            &self.vault,
            &self.accounts,
            self.active_account_id.as_deref(),
        );
        self.messages = self
            .vault
            .search_messages(
                self.active_account_id.as_deref(),
                folder_filter,
                &self.search_query,
                self.message_list_limit,
            )
            .unwrap_or_default();

        if !self.messages.iter().any(|m| m.id == self.selected_msg_id) {
            // Preserve the user's currently open older message (beyond the top-200 window)
            // when a background sync/IDLE refresh fires and the message still belongs to the
            // active view, instead of yanking the reader back to the newest top message.
            let preserved = if !self.selected_msg_id.is_empty()
                && (same_view_query || self.search_query.trim().is_empty())
            {
                self.vault
                    .get_message_by_id(&self.selected_msg_id)
                    .ok()
                    .flatten()
                    .filter(|m| {
                        super::message_belongs_to_active_view(
                            m,
                            self.active_account_id.as_deref(),
                            folder_filter,
                            &self.folders,
                        )
                    })
            } else {
                None
            };

            if let Some(msg) = preserved {
                self.messages.push(msg);
            } else {
                self.selected_msg_id = self
                    .messages
                    .first()
                    .map(|m| m.id.clone())
                    .unwrap_or_default();
                self.active_attachments = if self.selected_msg_id.is_empty() {
                    Vec::new()
                } else {
                    load_attachment_metas(&self.vault, &self.selected_msg_id)
                };
                self.latest_render = None;
                self.hovered_link = None;
                self.show_full_headers = false;
                self.raw_source_modal = None;
                self.dispatch_selected_render(cx);
            }
        }
        if same_view_query {
            self.refresh_vlist_preserve_total(cx);
        } else {
            self.refresh_vlist_query(cx);
        }
    }

    pub(crate) fn build_message_list_query_spec(&self) -> mail_core::domain::MessageListQuerySpec {
        let folder_id = if self.search_query.trim().is_empty() {
            Some(self.active_folder_id.clone())
        } else {
            None
        };
        let sender_domains = if self.filter == QuickFilter::Contacts {
            let mut doms: Vec<String> = self.known_contact_domains.iter().cloned().collect();
            doms.sort();
            doms
        } else {
            Vec::new()
        };
        mail_core::domain::MessageListQuerySpec {
            account_id: self.active_account_id.clone(),
            folder_id,
            search_query: self.search_query.clone(),
            filter_unread: self.filter == QuickFilter::Unread,
            filter_starred: self.filter == QuickFilter::Starred,
            filter_attachments: self.filter == QuickFilter::Attachments,
            filter_security: self.filter == QuickFilter::Security,
            active_tag: self.active_tag_filter.clone(),
            sender_domains,
            server_uid_filter: self
                .server_matched_uids
                .as_ref()
                .map(|s| {
                    let mut v: Vec<u32> = s.iter().copied().collect();
                    v.sort_unstable();
                    v
                }),
            group_by_thread: self.settings.threaded_view,
        }
    }

    pub(crate) fn refresh_vlist_query(&mut self, cx: &mut Context<Self>) {
        let spec = self.build_message_list_query_spec();
        let changed = self.vlist.set_query(spec.clone());
        if !changed && self.vlist.total_refresh_in_flight {
            return;
        }
        self.vlist.total_refresh_in_flight = true;
        let gen = self.vlist.query_generation;
        let vault = self.vault.clone();
        let page_size = super::virtual_mailbox::VIRTUAL_PAGE_SIZE;
        let task = cx.background_executor().spawn(async move {
            let total = vault.count_messages_filtered(&spec).unwrap_or(0);
            let page0 = if total > 0 {
                vault
                    .fetch_message_page(&spec, 0, page_size)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            (total, page0)
        });
        cx.spawn(async move |this, cx| {
            let (total, page0) = task.await;
            let _ = this.update(cx, |shell, cx| {
                if shell.vlist.query_generation != gen {
                    return;
                }
                shell.vlist.total_refresh_in_flight = false;
                shell.vlist.total_rows = total;
                if total > 0 {
                    shell.vlist.insert_page(gen, 0, page0);
                } else {
                    shell.vlist.pages_lru.clear();
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn refresh_vlist_preserve_total(&mut self, cx: &mut Context<Self>) {
        let spec = self.build_message_list_query_spec();
        let changed_spec = self.vlist.set_query(spec.clone());
        if !changed_spec && self.vlist.total_refresh_in_flight {
            return;
        }
        self.vlist.total_refresh_in_flight = true;
        let gen = self.vlist.query_generation;
        let visible_pages = self.vlist.visible_page_indices();
        let vault = self.vault.clone();
        let page_size = super::virtual_mailbox::VIRTUAL_PAGE_SIZE;
        let task = cx.background_executor().spawn(async move {
            let total = vault.count_messages_filtered(&spec).unwrap_or(0);
            let mut fetched = Vec::with_capacity(visible_pages.len());
            if total > 0 {
                let max_page = total.saturating_sub(1) / page_size;
                for p in visible_pages {
                    if p <= max_page {
                        let rows = vault
                            .fetch_message_page(&spec, p * page_size, page_size)
                            .unwrap_or_default();
                        fetched.push((p, rows));
                    }
                }
                if fetched.is_empty() {
                    let rows = vault
                        .fetch_message_page(&spec, 0, page_size)
                        .unwrap_or_default();
                    fetched.push((0, rows));
                }
            }
            (total, fetched)
        });
        cx.spawn(async move |this, cx| {
            let (total, fetched) = task.await;
            let _ = this.update(cx, |shell, cx| {
                if shell.vlist.apply_background_refresh(gen, total, fetched) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Requests uncached virtual-list pages covering `visible_range` (±1 neighbor page).
    /// Safe to invoke during `uniform_list` layout/render: never calls `cx.notify()` synchronously.
    pub(crate) fn request_vlist_pages(
        &mut self,
        visible_range: std::ops::Range<usize>,
        cx: &mut Context<Self>,
    ) {
        let need = self.vlist.claim_pages_for_range(visible_range);
        if need.is_empty() {
            return;
        }
        let gen = self.vlist.query_generation;
        let spec = self.vlist.query_spec.clone();
        let vault = self.vault.clone();
        let page_size = super::virtual_mailbox::VIRTUAL_PAGE_SIZE;
        for page_idx in need {
            let spec_p = spec.clone();
            let vault_p = vault.clone();
            let task = cx.background_executor().spawn(async move {
                vault_p.fetch_message_page(&spec_p, page_idx * page_size, page_size)
            });
            cx.spawn(async move |this, cx| {
                let res = task.await;
                let _ = this.update(cx, |shell, cx| {
                    match res {
                        Ok(rows) => {
                            if shell.vlist.insert_page(gen, page_idx, rows) {
                                cx.notify();
                            }
                        }
                        Err(_) => {
                            shell.vlist.release_in_flight(gen, page_idx);
                        }
                    }
                });
            })
            .detach();
        }
    }

    pub(crate) fn select_virtual_message_with_modifiers(
        &mut self,
        row_idx: usize,
        message_id: String,
        account_id: String,
        unread: bool,
        ctrl: bool,
        shift: bool,
        cx: &mut Context<Self>,
    ) {
        if shift {
            let anchor_id = self
                .selection_anchor_id
                .clone()
                .or_else(|| (!self.selected_msg_id.is_empty()).then(|| self.selected_msg_id.clone()));
            let anchor_pos = anchor_id.as_deref().and_then(|aid| {
                self.vlist.pages_lru.iter().find_map(|(p, rows)| {
                    rows.iter()
                        .position(|m| m.id == aid)
                        .map(|off| p * super::virtual_mailbox::VIRTUAL_PAGE_SIZE + off)
                })
            });
            if let Some(a_idx) = anchor_pos {
                let lo = a_idx.min(row_idx);
                let hi = a_idx.max(row_idx);
                if hi.saturating_sub(lo) <= 5_000 {
                    if let Ok(ids) = self
                        .vault
                        .list_message_ids_in_range(&self.vlist.query_spec, lo, hi)
                    {
                        self.selected_msg_ids = ids.into_iter().collect();
                    }
                } else {
                    self.selected_msg_ids.insert(message_id.clone());
                }
            } else {
                self.selected_msg_ids.insert(message_id.clone());
            }
            if self.selection_anchor_id.is_none() {
                self.selection_anchor_id = Some(message_id.clone());
            }
            self.select_virtual_message_by_id(&message_id, &account_id, false, false, cx);
            return;
        }
        if ctrl {
            if self.selected_msg_ids.is_empty() && !self.selected_msg_id.is_empty() {
                self.selected_msg_ids.insert(self.selected_msg_id.clone());
            }
            if !self.selected_msg_ids.remove(&message_id) {
                self.selected_msg_ids.insert(message_id.clone());
            }
            self.selection_anchor_id = Some(message_id.clone());
            self.select_virtual_message_by_id(&message_id, &account_id, false, false, cx);
            return;
        }
        self.select_virtual_message_by_id(&message_id, &account_id, unread, true, cx);
    }

    pub(crate) fn select_virtual_message_by_id(
        &mut self,
        message_id: &str,
        account_id: &str,
        mark_read: bool,
        clear_multi: bool,
        cx: &mut Context<Self>,
    ) {
        let Ok(Some(mut msg)) = self.vault.get_message_by_id(message_id) else {
            return;
        };
        if mark_read && msg.unread {
            let _ = self.vault.set_message_read_state(account_id, message_id, false);
            msg.unread = false;
            self.vlist.patch_row_flags(message_id, Some(false), None);
        }
        if let Some(existing) = self.messages.iter_mut().find(|m| m.id == msg.id) {
            *existing = msg.clone();
        } else {
            // Keep `self.messages` bounded while ensuring `current_message()` resolves instantly.
            if self.messages.len() > 2_000 {
                self.messages.pop();
            }
            self.messages.push(msg.clone());
        }
        self.selected_msg_id = msg.id.clone();
        if clear_multi {
            self.selected_msg_ids.clear();
            self.selection_anchor_id = Some(msg.id.clone());
        }
        self.focus_region = FocusRegion::MessageList;
        self.keyboard_focus_visible = false;
        self.small_pane_mode = SmallViewportMode::Reader;
        self.active_tab = ActiveTab::Inbox;
        self.reset_reader_interaction_state(msg.id.clone(), &msg, cx);
    }

    pub(crate) fn start_or_resume_bulk_sync_for_active(
        &mut self,
        active_only: bool,
        cx: &mut Context<Self>,
    ) {
        let target_acct = if active_only {
            self.active_account_id.as_deref().or_else(|| {
                self.folders
                    .iter()
                    .find(|f| f.id == self.active_folder_id)
                    .map(|f| f.account_id.as_str())
            })
        } else {
            None
        };
        let lang = self.settings.language;
        match self.vault.start_or_resume_bulk_sync(
            target_acct,
            None,
            self.settings.full_sync_body_policy,
            self.settings.full_sync_include_spam_trash,
            self.settings.full_sync_throttle_ms,
        ) {
            Ok(0) => {
                self.bulk_sync_snap = self.vault.bulk_sync_live_snapshot();
            }
            Ok(n) => {
                self.bulk_sync_snap = self.vault.bulk_sync_live_snapshot();
                self.status_note = if lang.is_zh() {
                    format!("已启动 {n} 个账户的全量后台同步（低优先级、可随时暂停）")
                } else {
                    format!("Started full background sync for {n} account(s) (resumable, low-priority)")
                };
            }
            Err(err) => {
                self.status_note = err;
            }
        }
        cx.notify();
    }

    pub(crate) fn pause_bulk_sync_now(&mut self, cx: &mut Context<Self>) {
        self.vault.pause_bulk_sync();
        self.bulk_sync_snap = self.vault.bulk_sync_live_snapshot();
        cx.notify();
    }

    pub(crate) fn start_bulk_sync_progress_watcher(&mut self, cx: &mut Context<Self>) {
        if self.bulk_sync_watcher_started {
            return;
        }
        self.bulk_sync_watcher_started = true;
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let mut last_rev = 0u64;
            let mut last_synced_headers = u32::MAX;
            let mut last_folder_id = String::new();
            let mut last_list_refresh = std::time::Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(std::time::Instant::now);
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                let snap = vault.bulk_sync_live_snapshot();
                if snap.progress_rev == last_rev {
                    continue;
                }
                let status_changed_to_terminal = matches!(
                    snap.status,
                    mail_core::domain::BulkSyncRunStatus::Completed
                        | mail_core::domain::BulkSyncRunStatus::Paused
                        | mail_core::domain::BulkSyncRunStatus::Error
                );
                let headers_changed = snap.synced_headers != last_synced_headers
                    || snap.active_folder_id != last_folder_id;
                last_rev = snap.progress_rev;
                let should_refresh_ledger = status_changed_to_terminal
                    || last_list_refresh.elapsed() >= Duration::from_millis(1500);
                let should_refresh_list =
                    status_changed_to_terminal || (headers_changed && should_refresh_ledger);
                if should_refresh_ledger {
                    last_list_refresh = std::time::Instant::now();
                }
                if should_refresh_list {
                    last_synced_headers = snap.synced_headers;
                    last_folder_id = snap.active_folder_id.clone();
                }
                let updated = this.update(cx, |shell, cx| {
                    shell.bulk_sync_snap = snap;
                    if should_refresh_ledger {
                        shell.refresh_outbound_ledger();
                    }
                    if should_refresh_list {
                        if status_changed_to_terminal {
                            shell.refresh_account_metadata();
                            shell.reload_messages_from_vault(cx);
                        } else {
                            shell.refresh_vlist_preserve_total(cx);
                        }
                    }
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    pub(crate) fn render_bulk_sync_settings_card(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.settings.language;
        let policy = self.settings.full_sync_body_policy;
        let chip = |id: &'static str, label: String, active: bool| {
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
        let is_running = matches!(
            self.bulk_sync_snap.status,
            mail_core::domain::BulkSyncRunStatus::Running
                | mail_core::domain::BulkSyncRunStatus::ThrottledBackoff
        );
        div()
            .p(p.sp(14.0))
            .rounded(p.r_lg)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .gap(p.sp(10.0))
            .child(
                div()
                    .text_size(p.sp(14.0))
                    .text_color(p.text_primary)
                    .child(tr(
                        lang,
                        "Full-Mailbox Background Sync & Virtual Scrolling (100k–500k+)",
                        "全量后台同步与虚拟滚动（10 万–50 万封以上）",
                    )),
            )
            .child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "Resumable low-priority OS worker threads mirror remote \\Seen/\\Flagged flags 1:1 without blocking the UI or spamming notifications.",
                        "独立低优先级后台线程断点续传拉取，严格 1:1 同步服务端已读/星标状态，不阻塞界面、不触发新邮件弹窗轰炸。",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        chip(
                            "set-full-bg-sync-toggle",
                            if self.settings.full_background_sync {
                                tr(lang, "Auto Full Sync: ON", "启动自动全量同步：开").to_owned()
                            } else {
                                tr(lang, "Auto Full Sync: OFF (Default)", "启动自动全量同步：关（默认）").to_owned()
                            },
                            self.settings.full_background_sync,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.full_background_sync = !this.settings.full_background_sync;
                            this.persist_settings();
                            if this.settings.full_background_sync {
                                this.start_or_resume_bulk_sync_for_active(false, cx);
                            } else {
                                this.pause_bulk_sync_now(cx);
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            "set-full-sync-spam-trash",
                            if self.settings.full_sync_include_spam_trash {
                                tr(lang, "Include Spam & Trash: ON", "包含垃圾/废纸篓：开").to_owned()
                            } else {
                                tr(lang, "Include Spam & Trash: OFF", "包含垃圾/废纸篓：关").to_owned()
                            },
                            self.settings.full_sync_include_spam_trash,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.full_sync_include_spam_trash =
                                !this.settings.full_sync_include_spam_trash;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            "set-full-sync-action-btn",
                            if is_running {
                                tr(lang, "Pause Full Sync", "暂停全量同步").to_owned()
                            } else {
                                tr(lang, "Start / Resume All Accounts", "立即开始 / 续传全部账户").to_owned()
                            },
                            is_running,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if is_running {
                                this.pause_bulk_sync_now(cx);
                            } else {
                                this.start_or_resume_bulk_sync_for_active(false, cx);
                            }
                        })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_tertiary)
                            .child(tr(lang, "Body Policy:", "正文策略：")),
                    )
                    .child(
                        chip(
                            "set-bulk-policy-headers",
                            tr(lang, "Headers Only (Fastest)", "仅邮件头（最快，推荐）").to_owned(),
                            matches!(policy, mail_core::domain::FullSyncBodyPolicy::HeadersOnly),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.full_sync_body_policy =
                                mail_core::domain::FullSyncBodyPolicy::HeadersOnly;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            "set-bulk-policy-90d",
                            tr(lang, "Recent 90 Days Bodies", "最近 90 天正文").to_owned(),
                            matches!(policy, mail_core::domain::FullSyncBodyPolicy::RecentBodiesDays(_)),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.full_sync_body_policy =
                                mail_core::domain::FullSyncBodyPolicy::RecentBodiesDays(90);
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            "set-bulk-policy-all",
                            tr(lang, "Archive All Bodies", "归档全部正文").to_owned(),
                            matches!(policy, mail_core::domain::FullSyncBodyPolicy::AllBodies),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.full_sync_body_policy =
                                mail_core::domain::FullSyncBodyPolicy::AllBodies;
                            this.persist_settings();
                            cx.notify();
                        })),
                    ),
            )
            .into_any_element()
    }

    pub(crate) fn visible_message_indices(&self) -> Vec<usize> {
        self.messages
            .iter()
            .enumerate()
            .filter(|(_, msg)| {
                let server_ok = match &self.server_matched_uids {
                    Some(uids) => msg.uid.is_some_and(|u| uids.contains(&u)),
                    None => true,
                };
                let filter_ok = match self.filter {
                    super::QuickFilter::All => true,
                    super::QuickFilter::Unread => msg.unread,
                    super::QuickFilter::Starred => msg.starred,
                    super::QuickFilter::Attachments => msg.has_attachments,
                    super::QuickFilter::Contacts => {
                        sender_matches_known_domains(&msg.sender_address, &self.known_contact_domains)
                            || self
                                .pim
                                .known_contact_emails
                                .contains(&msg.sender_address.trim().to_ascii_lowercase())
                    }
                    super::QuickFilter::Security => msg.phishing_warning,
                };
                let tag_ok = match &self.active_tag_filter {
                    Some(tag) => serde_json::from_str::<Vec<String>>(&msg.tags_json)
                        .unwrap_or_default()
                        .iter()
                        .any(|t| t == tag),
                    None => true,
                };
                server_ok && filter_ok && tag_ok
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub(crate) fn current_message(&self) -> Option<&MessageRecord> {
        self.messages.iter().find(|m| m.id == self.selected_msg_id)
    }

    pub(crate) fn select_message(&mut self, index: usize, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(msg) = self.messages.get(index).cloned() {
            self.selected_msg_id = msg.id.clone();
            self.selected_msg_ids.clear();
            self.selection_anchor_id = Some(self.selected_msg_id.clone());
            self.focus_region = FocusRegion::MessageList;
            self.keyboard_focus_visible = false;
            self.small_pane_mode = SmallViewportMode::Reader;
            if msg.unread {
                let _ = self
                    .vault
                    .set_message_read_state(&msg.account_id, &msg.id, false);
                if let Some(m) = self.messages.get_mut(index) {
                    m.unread = false;
                }
                self.vlist.patch_row_flags(&msg.id, Some(false), None);
            }
            self.reset_reader_interaction_state(msg.id.clone(), &msg, cx);
        }
    }

    pub(crate) fn select_message_with_modifiers(
        &mut self,
        index: usize,
        ordered_ids: &[String],
        ctrl: bool,
        shift: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(msg) = self.messages.get(index).cloned() else {
            return;
        };
        if shift {
            let anchor = self
                .selection_anchor_id
                .as_deref()
                .or((!self.selected_msg_id.is_empty()).then_some(self.selected_msg_id.as_str()));
            self.selected_msg_ids = compute_shift_selection_range(ordered_ids, anchor, &msg.id);
            if self.selection_anchor_id.is_none() {
                self.selection_anchor_id = Some(msg.id.clone());
            }
            self.selected_msg_id = msg.id.clone();
            self.focus_region = FocusRegion::MessageList;
            self.keyboard_focus_visible = false;
            self.reset_reader_interaction_state(msg.id.clone(), &msg, cx);
            return;
        }
        if ctrl {
            if self.selected_msg_ids.is_empty() && !self.selected_msg_id.is_empty() {
                self.selected_msg_ids.insert(self.selected_msg_id.clone());
            }
            if !self.selected_msg_ids.remove(&msg.id) {
                self.selected_msg_ids.insert(msg.id.clone());
            }
            self.selection_anchor_id = Some(msg.id.clone());
            self.selected_msg_id = msg.id.clone();
            self.focus_region = FocusRegion::MessageList;
            self.keyboard_focus_visible = false;
            self.reset_reader_interaction_state(msg.id.clone(), &msg, cx);
            return;
        }
        self.select_message(index, window, cx);
    }

    pub(crate) fn clear_multi_selection(&mut self, cx: &mut Context<Self>) {
        self.selected_msg_ids.clear();
        self.selection_anchor_id = (!self.selected_msg_id.is_empty())
            .then_some(self.selected_msg_id.clone());
        cx.notify();
    }

    pub(crate) fn select_message_by_id(&mut self, message_id: &str, cx: &mut Context<Self>) {
        let msg = if let Some(idx) = self.messages.iter().position(|m| m.id == message_id) {
            self.messages[idx].clone()
        } else if let Ok(Some(fetched)) = self.vault.get_message_by_id(message_id) {
            if self.messages.len() > 2_000 {
                self.messages.pop();
            }
            self.messages.push(fetched.clone());
            fetched
        } else {
            return;
        };
        self.selected_msg_id = msg.id.clone();
        self.selected_msg_ids.clear();
        self.selection_anchor_id = Some(msg.id.clone());
        self.small_pane_mode = SmallViewportMode::Reader;
        self.active_tab = ActiveTab::Inbox;
        self.reset_reader_interaction_state(msg.id.clone(), &msg, cx);
    }

    pub(crate) fn open_message_in_tab(
        &mut self,
        message_id: &str,
        subject: &str,
        cx: &mut Context<Self>,
    ) {
        push_capped_message_tab(&mut self.open_message_tabs, message_id, subject);
        if self.selected_msg_id != message_id {
            self.select_message_by_id(message_id, cx);
        } else {
            self.active_tab = ActiveTab::Inbox;
            self.small_pane_mode = SmallViewportMode::Reader;
            cx.notify();
        }
    }

    pub(crate) fn close_message_tab(&mut self, message_id: &str, cx: &mut Context<Self>) {
        let Some(pos) = self
            .open_message_tabs
            .iter()
            .position(|t| t.message_id == message_id)
        else {
            return;
        };
        self.open_message_tabs.remove(pos);
        if self.selected_msg_id == message_id {
            if let Some(next_tab) = self
                .open_message_tabs
                .get(pos)
                .or_else(|| self.open_message_tabs.last())
                .cloned()
            {
                self.select_message_by_id(&next_tab.message_id, cx);
                return;
            }
        }
        cx.notify();
    }

    fn reset_reader_interaction_state(
        &mut self,
        msg_id: String,
        msg: &MessageRecord,
        cx: &mut Context<Self>,
    ) {
        self.active_attachments = load_attachment_metas(&self.vault, &msg_id);
        self.allow_remote_for_current = false;
        self.resolved_remote_images.clear();
        self.cached_remote_image_urls.clear();
        self.remote_failed_reasons.clear();
        if self.settings.cache_loaded_remote_images
            && !self.vault.enterprise_policy().lock_remote_content_blocked
        {
            if let Ok(cached_imgs) = self
                .vault
                .load_cached_remote_images(&msg.account_id, &msg_id)
            {
                if !cached_imgs.is_empty() {
                    self.cached_remote_image_urls = cached_imgs.keys().cloned().collect();
                    self.resolved_remote_images = cached_imgs;
                    self.allow_remote_for_current = true;
                }
            }
        }
        self.auto_remote_attempted_msg_id = None;
        self.show_whitelist_popover = false;
        self.show_remote_urls_popover = false;
        self.show_move_popover = false;
        self.show_full_headers = false;
        self.latest_render = None;
        self.raw_source_modal = None;
        self.confirm_link_target = None;
        self.manual_dkim_note = None;
        self.hovered_link = None;
        self.selected_text_box_range = None;
        self.selecting_text_boxes = false;
        self.find_match_idx = 0;
        self.decrypted_pgp_report = None;
        self.active_pdf_preview = None;
        self.active_spam_assessment = self
            .vault
            .assess_message_spam(msg, &msg.preview)
            .ok()
            .map(|a| (msg_id, a));
        self.dispatch_selected_render(cx);
        cx.notify();
    }

    pub(crate) fn step_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        let visible = self.visible_message_indices();
        if visible.is_empty() {
            return;
        }
        let pos = visible
            .iter()
            .position(|&idx| self.messages[idx].id == self.selected_msg_id)
            .unwrap_or(0) as isize;
        let next = (pos + delta).clamp(0, visible.len() as isize - 1) as usize;
        let next_msg = self.messages[visible[next]].clone();
        self.selected_msg_id = next_msg.id.clone();
        self.selected_msg_ids.clear();
        self.selection_anchor_id = Some(next_msg.id.clone());
        self.reset_reader_interaction_state(next_msg.id.clone(), &next_msg, cx);
    }

    pub(crate) fn schedule_idle_reclaim(&mut self, cx: &mut Context<Self>) {
        self.idle_generation = self.idle_generation.saturating_add(1);
        let gen = self.idle_generation;
        let vault = self.vault.clone();
        let supervisor = Arc::clone(&self.supervisor);
        let run_precache = self.settings.background_body_precache;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_secs(3))
                .await;
            let should_run = this
                .read_with(cx, |shell, _| shell.idle_generation == gen)
                .unwrap_or(false);
            if !should_run {
                return;
            }
            let _ = cx
                .background_executor()
                .spawn(async move {
                    if run_precache {
                        let _ = run_bounded_worker_precache(&vault, &supervisor, 4);
                    }
                    let _ = vault.idle_reparse_step(1);
                    let _ = vault.incremental_vacuum_blobs(32);
                    let _ = vault.shrink_db_memory();
                    reclaim_idle_heap();
                })
                .await;
        })
        .detach();
    }

    pub(crate) fn persist_settings(&self) {
        let _ = self.vault.save_settings(&self.settings);
    }

    pub(crate) fn schedule_window_bounds_save(
        &mut self,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if !self.persist_window_bounds {
            return;
        }
        let wb = window.window_bounds();
        let (next_w, next_h, next_x, next_y, next_max) = match wb {
            WindowBounds::Windowed(b) => {
                let w_f: f32 = b.size.width.into();
                let h_f: f32 = b.size.height.into();
                let x_f: f32 = b.origin.x.into();
                let y_f: f32 = b.origin.y.into();
                if w_f < 100.0 || h_f < 100.0 {
                    return;
                }
                (
                    clamp_window_width_px(w_f.round() as u16),
                    clamp_window_height_px(h_f.round() as u16),
                    Some(x_f.round() as i32),
                    Some(y_f.round() as i32),
                    false,
                )
            }
            WindowBounds::Maximized(b) => {
                let w_f: f32 = b.size.width.into();
                let h_f: f32 = b.size.height.into();
                if w_f >= 720.0 && h_f >= 520.0 {
                    let x_f: f32 = b.origin.x.into();
                    let y_f: f32 = b.origin.y.into();
                    (
                        clamp_window_width_px(w_f.round() as u16),
                        clamp_window_height_px(h_f.round() as u16),
                        Some(x_f.round() as i32),
                        Some(y_f.round() as i32),
                        true,
                    )
                } else {
                    (
                        self.settings.window_width_px,
                        self.settings.window_height_px,
                        self.settings.window_x_px,
                        self.settings.window_y_px,
                        true,
                    )
                }
            }
            WindowBounds::Fullscreen(_) => return,
        };
        if next_w == self.settings.window_width_px
            && next_h == self.settings.window_height_px
            && next_x == self.settings.window_x_px
            && next_y == self.settings.window_y_px
            && next_max == self.settings.window_maximized
        {
            return;
        }
        self.bounds_debounce_gen = self.bounds_debounce_gen.saturating_add(1);
        let gen = self.bounds_debounce_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(250))
                .await;
            let _ = this.update(cx, |shell, _| {
                if shell.bounds_debounce_gen == gen && shell.persist_window_bounds {
                    shell.settings.window_width_px = next_w;
                    shell.settings.window_height_px = next_h;
                    shell.settings.window_x_px = next_x;
                    shell.settings.window_y_px = next_y;
                    shell.settings.window_maximized = next_max;
                    shell.persist_settings();
                }
            });
        })
        .detach();
    }

    pub(crate) fn start_notification_click_watcher(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                let clicks = mail_platform::drain_notification_clicks();
                if clicks.is_empty() {
                    continue;
                }
                let res = this.update_in(cx, |shell, win, cx| {
                    win.activate_window();
                    for ev in clicks {
                        shell.handle_notification_click(ev, cx);
                    }
                });
                if res.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    pub(crate) fn handle_notification_click(
        &mut self,
        ev: mail_platform::NotificationClickEvent,
        cx: &mut Context<Self>,
    ) {
        self.active_tab = ActiveTab::Inbox;
        let Some(mid) = ev.message_id else {
            self.select_account_scope(None, cx);
            return;
        };
        let found = self
            .messages
            .iter()
            .find(|m| m.id == mid)
            .cloned()
            .or_else(|| self.vault.get_message_by_id(&mid).ok().flatten());
        let Some(msg) = found else {
            self.status_note = mail_core::presentation::tr(
                self.settings.language,
                "Notification email is no longer present in local vault.",
                "提示对应的邮件已不在本地加密库中。",
            )
            .to_owned();
            cx.notify();
            return;
        };
        if self.active_account_id.as_deref() != Some(msg.account_id.as_str())
            || self.active_folder_id != msg.folder_id
            || self.server_matched_uids.is_some()
        {
            self.active_account_id = Some(msg.account_id.clone());
            self.active_folder_id = msg.folder_id.clone();
            self.server_matched_uids = None;
            self.reload_messages_from_vault(cx);
        }
        if msg.unread {
            let _ = self
                .vault
                .set_message_read_state(&msg.account_id, &msg.id, false);
            if let Some(m) = self.messages.iter_mut().find(|m| m.id == msg.id) {
                m.unread = false;
            }
        }
        self.select_message_by_id(&msg.id, cx);
        cx.notify();
    }

    pub(crate) fn refresh_outbound_ledger(&mut self) {
        self.ledger_total_count = self.vault.count_ledger_entries().unwrap_or(0);
        self.ledger_entries = self.vault.recent_ledger_entries(100).unwrap_or_default();
    }

    pub(crate) fn refresh_account_metadata(&mut self) {
        self.accounts = self.vault.list_accounts().unwrap_or_default();
        self.configured_endpoint_accounts = self
            .vault
            .list_configured_endpoint_account_ids()
            .into_iter()
            .collect();
        self.sync_cursors = self.vault.list_sync_cursors().unwrap_or_default();
        self.sync_failures = self.vault.list_sync_failures(None, 50).unwrap_or_default();
        self.folders = self.vault.list_folders(None).unwrap_or_default();
        self.refresh_outbound_ledger();
    }

    pub(crate) fn cycle_account_color(&mut self, account_id: &str, cx: &mut Context<Self>) {
        let Some(acct) = self.accounts.iter().find(|a| a.id == account_id).cloned() else {
            return;
        };
        let next_color = (acct.color_index + 1) % (super::ACCOUNT_PALETTE.len() as u16);
        match self
            .vault
            .update_account_profile(&acct.id, &acct.label, next_color)
        {
            Ok(true) => {
                self.refresh_account_metadata();
                self.status_note = format!("Updated badge color for `{}`.", acct.email);
            }
            Ok(false) => {
                self.status_note = format!("Account `{}` was not found.", acct.email);
            }
            Err(err) => {
                self.status_note = format!("Failed to update account color: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn open_account_reauth_wizard(
        &mut self,
        account_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(acct) = self.accounts.iter().find(|a| a.id == account_id).cloned() else {
            return;
        };
        let ep = self
            .vault
            .get_account_endpoint(&acct.id)
            .ok()
            .flatten();
        self.wizard.open_for_reauth(&acct, ep.as_ref());
        self.sync_wizard_inputs(window, cx);
        cx.notify();
    }

    pub(crate) fn confirm_delete_account(&mut self, account_id: String, cx: &mut Context<Self>) {
        self.pending_delete_account_id = None;
        let doomed_msg_ids: HashSet<String> = self
            .vault
            .search_messages(Some(&account_id), None, "", 50_000)
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect();
        match self.vault.delete_account_permanently(&account_id) {
            Ok(purged_blobs) => {
                if self.active_account_id.as_deref() == Some(account_id.as_str()) {
                    self.active_account_id = None;
                }
                self.open_message_tabs
                    .retain(|tab| !doomed_msg_ids.contains(&tab.message_id));
                let deleting_selected = self
                    .current_message()
                    .is_some_and(|m| m.account_id == account_id);
                if deleting_selected {
                    self.selected_msg_id.clear();
                    self.latest_render = None;
                    self.active_pdf_preview = None;
                    self.decrypted_pgp_report = None;
                    self.active_spam_assessment = None;
                }
                self.selected_msg_ids.clear();
                self.refresh_account_metadata();
                self.known_contact_domains = collect_known_contact_domains_for(
                    &self.vault,
                    &self.accounts,
                    self.active_account_id.as_deref(),
                );
                let next_acct = self.accounts.first().map(|a| a.id.clone()).unwrap_or_default();
                if let Ok(mut guard) = self.supervisor.lock() {
                    guard.ensure_account_isolation(&next_acct);
                }
                self.reload_messages_from_vault(cx);
                if self.settings.auto_sync_idle {
                    self.restart_idle_watcher(cx);
                }
                self.status_note = format!(
                    "Permanently deleted account `{account_id}`, FTS5 index rows, and {purged_blobs} encrypted blob(s)."
                );
            }
            Err(err) => {
                self.status_note = format!("Account deletion failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn add_deterministic_spam_rule(
        &mut self,
        kind: SpamRuleKind,
        pattern: &str,
        cx: &mut Context<Self>,
    ) -> bool {
        match self.vault.add_spam_rule(kind, pattern) {
            Ok(rule) => {
                self.spam_rules = self.vault.list_spam_rules().unwrap_or_default();
                if let Some(msg) = self.current_message().cloned() {
                    let body = self
                        .latest_render
                        .as_ref()
                        .filter(|r| !r.stage1.plain_text.is_empty())
                        .map(|r| r.stage1.plain_text.clone())
                        .unwrap_or_else(|| msg.preview.clone());
                    if let Ok(assessment) = self.vault.assess_message_spam(&msg, &body) {
                        self.active_spam_assessment = Some((msg.id, assessment));
                    }
                }
                let note = format!(
                    "Added deterministic spam rule: {} `{}`.",
                    rule.kind.as_str(),
                    rule.pattern
                );
                self.pgp_key_note = Some((BadgeTone::Info, note.clone()));
                self.status_note = note;
                cx.notify();
                true
            }
            Err(err) => {
                let note = format!("Spam rule rejected: {err}");
                self.pgp_key_note = Some((BadgeTone::Warning, note.clone()));
                self.status_note = note;
                cx.notify();
                false
            }
        }
    }

    pub(crate) fn add_spam_rule_from_input(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let pattern = self.spam_rule_input.read(cx).value().to_string();
        let kind = self.spam_rule_kind;
        if self.add_deterministic_spam_rule(kind, &pattern, cx) {
            if let Some(win) = window {
                self.spam_rule_input.update(cx, |s, cx| s.set_value("", win, cx));
            }
        }
    }

    pub(crate) fn delete_spam_rule_by_id(&mut self, rule_id: &str, cx: &mut Context<Self>) {
        if self.vault.delete_spam_rule(rule_id).unwrap_or(false) {
            self.spam_rules = self.vault.list_spam_rules().unwrap_or_default();
            if let Some(msg) = self.current_message().cloned() {
                let body = self
                    .latest_render
                    .as_ref()
                    .filter(|r| !r.stage1.plain_text.is_empty())
                    .map(|r| r.stage1.plain_text.clone())
                    .unwrap_or_else(|| msg.preview.clone());
                if let Ok(assessment) = self.vault.assess_message_spam(&msg, &body) {
                    self.active_spam_assessment = Some((msg.id, assessment));
                }
            }
            let note = "Removed deterministic spam rule.".to_owned();
            self.pgp_key_note = Some((BadgeTone::Info, note.clone()));
            self.status_note = note;
            cx.notify();
        }
    }

    pub(crate) fn add_custom_tag_to_current_message(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let raw = self.tag_input.read(cx).value().to_string();
        let clean = raw.trim();
        if clean.is_empty() {
            self.status_note = "Enter a tag name first.".to_owned();
            cx.notify();
            return;
        }
        if clean.chars().count() > 32 {
            self.status_note = "Tag name must be at most 32 characters.".to_owned();
            cx.notify();
            return;
        }
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let existing: Vec<String> = serde_json::from_str(&msg.tags_json).unwrap_or_default();
        if existing.iter().any(|t| t.eq_ignore_ascii_case(clean)) {
            self.status_note = format!("Tag `{clean}` is already on this message.");
            cx.notify();
            return;
        }
        match self.vault.toggle_message_tag(&msg.id, clean) {
            Ok(tags) => {
                if let Some(win) = window {
                    self.tag_input.update(cx, |s, cx| s.set_value("", win, cx));
                }
                self.tag_editor_open = false;
                self.status_note = format!("Added tag `{clean}` (tags: {}).", tags.join(", "));
                self.reload_messages_from_vault(cx);
            }
            Err(err) => {
                self.status_note = format!("Failed to add tag: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn remove_tag_from_current_message(&mut self, tag: &str, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        match self.vault.toggle_message_tag(&msg.id, tag) {
            Ok(_) => {
                if self
                    .active_tag_filter
                    .as_deref()
                    .is_some_and(|f| f.eq_ignore_ascii_case(tag))
                {
                    self.active_tag_filter = None;
                }
                self.status_note = format!("Removed tag `{tag}`.");
                self.reload_messages_from_vault(cx);
            }
            Err(err) => {
                self.status_note = format!("Failed to remove tag: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn create_custom_folder_from_input(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let raw = self.new_folder_input.read(cx).value().to_string();
        let Some(account_id) = self
            .active_account_id
            .clone()
            .or_else(|| self.accounts.first().map(|a| a.id.clone()))
        else {
            self.status_note = "Add an account before creating a custom folder.".to_owned();
            cx.notify();
            return;
        };
        match self.vault.create_custom_folder(&account_id, &raw) {
            Ok(folder) => {
                if let Some(win) = window {
                    self.new_folder_input
                        .update(cx, |s, cx| s.set_value("", win, cx));
                }
                self.new_folder_open = false;
                self.refresh_account_metadata();
                self.status_note = format!("Created custom folder `{}`.", folder.label);
            }
            Err(err) => {
                self.status_note = format!("Create folder failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn confirm_delete_custom_folder(
        &mut self,
        folder_id: String,
        cx: &mut Context<Self>,
    ) {
        self.pending_delete_folder_id = None;
        match self.vault.delete_custom_folder(&folder_id) {
            Ok(moved) => {
                if self.active_folder_id == folder_id {
                    self.active_folder_id = "archive".to_owned();
                }
                self.refresh_account_metadata();
                self.reload_messages_from_vault(cx);
                self.status_note = format!(
                    "Deleted custom folder (safely moved {moved} message(s) to Archive)."
                );
            }
            Err(err) => {
                self.status_note = format!("Delete folder failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn confirm_empty_active_folder(&mut self, cx: &mut Context<Self>) {
        let Some(folder_id) = self.pending_empty_folder_confirm.take() else {
            return;
        };
        let acct_scope = self.active_account_id.as_deref();
        let doomed_ids: HashSet<String> = self
            .vault
            .search_messages(acct_scope, Some(&folder_id), "", 50_000)
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect();
        match self.vault.empty_folder_permanently(acct_scope, &folder_id) {
            Ok((purged_msgs, purged_blobs)) => {
                self.open_message_tabs
                    .retain(|tab| !doomed_ids.contains(&tab.message_id));
                if doomed_ids.contains(&self.selected_msg_id) {
                    self.selected_msg_id.clear();
                    self.latest_render = None;
                    self.active_pdf_preview = None;
                    self.decrypted_pgp_report = None;
                    self.active_spam_assessment = None;
                }
                self.selected_msg_ids.clear();
                self.pending_perm_delete_ids = None;
                self.refresh_account_metadata();
                self.reload_messages_from_vault(cx);
                self.status_note = format!(
                    "Permanently emptied `{folder_id}` ({purged_msgs} message(s), {purged_blobs} encrypted blob(s) purged)."
                );
            }
            Err(err) => {
                self.status_note = format!("Empty folder failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn confirm_permanent_delete_messages(&mut self, cx: &mut Context<Self>) {
        let Some(ids) = self.pending_perm_delete_ids.take() else {
            return;
        };
        let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
        match self.vault.purge_messages_permanently(&ids) {
            Ok((purged_msgs, purged_blobs)) => {
                self.open_message_tabs
                    .retain(|tab| !id_set.contains(tab.message_id.as_str()));
                if id_set.contains(self.selected_msg_id.as_str()) {
                    self.selected_msg_id.clear();
                    self.latest_render = None;
                    self.active_pdf_preview = None;
                    self.decrypted_pgp_report = None;
                    self.active_spam_assessment = None;
                }
                self.selected_msg_ids.clear();
                self.refresh_account_metadata();
                self.reload_messages_from_vault(cx);
                self.status_note = format!(
                    "Permanently deleted {purged_msgs} message(s) and {purged_blobs} encrypted blob(s)."
                );
            }
            Err(err) => {
                self.status_note = format!("Permanent delete failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn trigger_account_sync(&mut self, acct_id: String, cx: &mut Context<Self>) {
        if self.sync_in_flight {
            return;
        }
        self.sync_in_flight = true;
        self.status_note = format!("Syncing {acct_id}...");
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.sync_account_now(&acct_id) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.sync_in_flight = false;
                match res {
                    Ok(msg) => shell.status_note = msg,
                    Err(err) => shell.status_note = format!("Sync: {err}"),
                }
                shell.flush_notifications_with_settings();
                shell.refresh_account_metadata();
                shell.reload_messages_from_vault(cx);
                shell.trigger_prerender_new_mail(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn refresh_localized_placeholders(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.settings.language;
        let set = |ent: &gpui::Entity<gpui_component::input::InputState>,
                   en: &'static str,
                   zh: &'static str,
                   window: &mut Window,
                   cx: &mut Context<Self>| {
            let txt = mail_core::presentation::tr(lang, en, zh);
            ent.update(cx, |s, cx| s.set_placeholder(txt, window, cx));
        };
        set(&self.search_input, "Search SQLCipher FTS5 (Ctrl+F)...", "搜索本地加密邮件 FTS5 (Ctrl+F)…", window, cx);
        set(&self.folder_filter_input, "Filter folders or tags...", "筛选文件夹或标签…", window, cx);
        set(&self.find_input, "Find in page (UI overlay · 0 tile re-rasters)...", "页内查找（叠层高亮 · 零重绘）…", window, cx);
        set(&self.cmd_palette_input, "Command Palette: type action, folder, account, or mail subject...", "命令面板：输入操作、文件夹、账户或主题…", window, cx);
        set(&self.update_url_input, "https://updates.example/tmail-manifest.json", "https://updates.example/tmail-manifest.json", window, cx);
        set(&self.spam_rule_input, "sender@domain.com or domain.com...", "发件人邮箱或域名…", window, cx);
        set(&self.tag_input, "New tag (e.g. Finance, Work)...", "新标签（如 财务、工作）…", window, cx);
        set(&self.new_folder_input, "Custom folder name...", "自定义文件夹名称…", window, cx);
        set(&self.vault_cur_pw_input, "Current Master Password...", "当前主密码…", window, cx);
        set(&self.vault_new_pw_input, "New Master Password (min 8 characters)...", "新主密码（至少 8 位）…", window, cx);
        set(&self.vault_confirm_pw_input, "Confirm New Master Password...", "确认新主密码…", window, cx);
        set(&self.wizard_inputs.label, "Display name (optional)", "显示名称（可选）", window, cx);
        set(&self.wizard_inputs.email, "name@example.com", "name@example.com", window, cx);
        set(&self.wizard_inputs.secret, "OAuth2 Client ID or App Password / Token...", "OAuth2 Client ID 或应用专用密码 / 令牌…", window, cx);
        set(&self.wizard_inputs.imap_host, "imap.example.com", "imap.example.com", window, cx);
        set(&self.wizard_inputs.smtp_host, "smtp.example.com", "smtp.example.com", window, cx);
        set(&self.compose_inputs.to, "Comma-separated recipient emails...", "收件人邮箱（逗号分隔）…", window, cx);
        set(&self.compose_inputs.cc, "Optional Cc recipients...", "抄送（可选）…", window, cx);
        set(&self.compose_inputs.bcc, "Bcc recipients (SMTP RCPT only; omitted from MIME headers)...", "密送（仅 SMTP 投递，不写入邮件头）…", window, cx);
        set(&self.compose_inputs.subject, "Message subject...", "邮件主题…", window, cx);
        let body_ph = mail_core::presentation::tr(
            lang,
            "Write encrypted message (CJK IME + selection + Markdown supported)...",
            "撰写加密邮件（支持中文输入法、选区与 Markdown）…",
        );
        self.compose_inputs.body.update(cx, |s, cx| s.set_placeholder(body_ph, window, cx));
        set(&self.identity_aliases_input, "alias1@domain.com, alias2@domain.com", "alias1@domain.com, alias2@domain.com", window, cx);
        let sig_ph = mail_core::presentation::tr(
            lang,
            "Signature text (inserted with -- )...",
            "邮件签名（自动前置 -- 分隔符）…",
        );
        self.identity_sig_input.update(cx, |s, cx| s.set_placeholder(sig_ph, window, cx));
        set(&self.filter_name_input, "Rule name (e.g. Invoices)...", "规则名称（如 账单归档）…", window, cx);
        set(&self.filter_from_input, "From contains...", "发件人包含…", window, cx);
        set(&self.filter_subject_input, "Subject contains...", "主题包含…", window, cx);
        set(&self.filter_value_input, "Tag or folder name...", "目标标签或文件夹名称…", window, cx);
        self.refresh_pim_placeholders(window, cx);
    }

    pub(crate) fn trigger_folder_sync(&mut self, folder_id: String, cx: &mut Context<Self>) {
        if self.folder_sync_in_flight || self.sync_in_flight {
            return;
        }
        let Some(folder) = self.folders.iter().find(|f| f.id == folder_id).cloned() else {
            return;
        };
        let acct_id = if folder.account_id.is_empty() {
            match self
                .active_account_id
                .clone()
                .or_else(|| self.accounts.first().map(|a| a.id.clone()))
            {
                Some(a) => a,
                None => return,
            }
        } else {
            folder.account_id.clone()
        };
        self.folder_sync_in_flight = true;
        self.status_note = if self.settings.language.is_zh() {
            format!("正在按需同步文件夹「{}」…", folder.label)
        } else {
            format!("Syncing folder `{}` on demand...", folder.label)
        };
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.sync_folder_window_now(&acct_id, &folder_id, 200) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.folder_sync_in_flight = false;
                match res {
                    Ok(msg) => shell.status_note = msg,
                    Err(err) => shell.status_note = format!("Folder sync: {err}"),
                }
                shell.refresh_account_metadata();
                shell.reload_messages_from_vault(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn open_identity_editor(
        &mut self,
        account_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.editing_identity_account_id.as_deref() == Some(account_id.as_str()) {
            self.editing_identity_account_id = None;
            cx.notify();
            return;
        }
        let ident = self
            .account_identities
            .get(&account_id)
            .cloned()
            .unwrap_or_else(|| mail_core::domain::AccountIdentityRecord::default_for(&account_id));
        let csv = ident.parsed_aliases().join(", ");
        let sig = ident.signature_text.clone();
        self.identity_sig_enabled = ident.signature_enabled;
        self.identity_aliases_input
            .update(cx, |s, cx| s.set_value(csv, window, cx));
        self.identity_sig_input
            .update(cx, |s, cx| s.set_value(sig, window, cx));
        self.editing_identity_account_id = Some(account_id);
        cx.notify();
    }

    pub(crate) fn save_editing_identity(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(acct_id) = self.editing_identity_account_id.clone() else {
            return;
        };
        let raw_aliases = self.identity_aliases_input.read(cx).value().to_string();
        let sig = self.identity_sig_input.read(cx).value().to_string();
        let enabled = self.identity_sig_enabled;
        match self
            .vault
            .save_account_identity(&acct_id, &raw_aliases, &sig, enabled)
        {
            Ok(rec) => {
                self.account_identities.insert(acct_id, rec);
                self.status_note = mail_core::presentation::tr(
                    self.settings.language,
                    "Saved account aliases and signature (encrypted in SQLCipher).",
                    "已保存账户别名与签名（加密存储于 SQLCipher）。",
                )
                .to_owned();
                self.editing_identity_account_id = None;
            }
            Err(err) => {
                self.status_note = if self.settings.language.is_zh() {
                    format!("保存别名/签名失败：{err}")
                } else {
                    format!("Save identity failed: {err}")
                };
            }
        }
        cx.notify();
    }

    pub(crate) fn add_mail_filter_rule_from_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let name = self.filter_name_input.read(cx).value().to_string();
        let from_pat = self.filter_from_input.read(cx).value().to_string();
        let subj_pat = self.filter_subject_input.read(cx).value().to_string();
        let target_val = self.filter_value_input.read(cx).value().to_string();
        let kind = self.filter_action_kind;
        let req_att = self.filter_require_att;
        match self.vault.add_mail_filter_rule(
            self.active_account_id.clone(),
            &name,
            &from_pat,
            &subj_pat,
            req_att,
            kind,
            &target_val,
        ) {
            Ok(_) => {
                self.mail_filter_rules = self.vault.list_mail_filter_rules().unwrap_or_default();
                self.filter_name_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.filter_from_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.filter_subject_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.filter_value_input
                    .update(cx, |s, cx| s.set_value("", window, cx));
                self.filter_require_att = false;
                self.status_note = mail_core::presentation::tr(
                    self.settings.language,
                    "Local mail filter rule saved (zero egress).",
                    "已保存本地邮件过滤规则（零外联）。",
                )
                .to_owned();
            }
            Err(err) => {
                self.status_note = if self.settings.language.is_zh() {
                    format!("规则无效：{err}")
                } else {
                    format!("Invalid filter rule: {err}")
                };
            }
        }
        cx.notify();
    }

    pub(crate) fn apply_mail_filter_rules_now(&mut self, cx: &mut Context<Self>) {
        let fid = self.active_folder_id.clone();
        match self
            .vault
            .apply_mail_filter_rules_to_folder(self.active_account_id.as_deref(), &fid)
        {
            Ok(touched) => {
                self.status_note = if self.settings.language.is_zh() {
                    format!("已对当前文件夹应用本地过滤规则：处理 {touched} 封邮件（零外联）。")
                } else {
                    format!("Applied local filter rules to current folder: updated {touched} message(s) (zero egress).")
                };
                self.reload_messages_from_vault(cx);
            }
            Err(err) => {
                self.status_note = format!("Filter rules: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn trigger_multi_account_sync(&mut self, cx: &mut Context<Self>) {
        if self.sync_in_flight {
            return;
        }
        self.sync_in_flight = true;
        self.status_note = "Multi-account incremental sync (IMAP + JMAP)...".to_owned();
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.sync_all_accounts_incremental() })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.sync_in_flight = false;
                match res {
                    Ok(summary) => {
                        shell.status_note = format!(
                            "Multi-sync: {}/{} ok ({} backoff, {} failed)",
                            summary.synced_ok,
                            summary.accounts_checked,
                            summary.skipped_backoff,
                            summary.failed
                        );
                    }
                    Err(err) => shell.status_note = format!("Multi-sync error: {err}"),
                }
                shell.flush_notifications_with_settings();
                shell.refresh_account_metadata();
                shell.reload_messages_from_vault(cx);
                shell.trigger_prerender_new_mail(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn trigger_backfill_older(&mut self, cx: &mut Context<Self>) {
        if self.backfill_in_flight {
            return;
        }
        let Some(acct_id) = self.active_account_id.clone().or_else(|| {
            self.folders
                .iter()
                .find(|f| f.id == self.active_folder_id)
                .map(|f| f.account_id.clone())
        }) else {
            return;
        };
        if !self.configured_endpoint_accounts.contains(&acct_id) {
            self.status_note = "Backfill applies to configured live IMAP accounts.".to_owned();
            return;
        }
        let folder_id = self
            .folders
            .iter()
            .find(|f| f.id == self.active_folder_id && f.account_id == acct_id)
            .or_else(|| self.folders.iter().find(|f| f.account_id == acct_id))
            .map(|f| f.id.clone())
            .unwrap_or_else(|| format!("{acct_id}:inbox"));

        self.backfill_in_flight = true;
        self.status_note = format!("Loading older messages in {folder_id}...");
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.backfill_folder_older(&acct_id, &folder_id, 200) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.backfill_in_flight = false;
                match res {
                    Ok(n) => {
                        if n > 0 {
                            shell.message_list_limit = shell.message_list_limit.saturating_add(n).min(5000);
                        }
                        shell.status_note = if n == 0 {
                            mail_core::presentation::tr(
                                shell.settings.language,
                                "No older headers remaining on server.",
                                "服务器上已无更早的邮件头。",
                            )
                            .to_owned()
                        } else if shell.settings.language.is_zh() {
                            format!("已从 IMAP 回填加载 {n} 封更早的邮件头")
                        } else {
                            format!("Loaded {n} older message headers from IMAP")
                        };
                    }
                    Err(err) => shell.status_note = format!("Backfill: {err}"),
                }
                shell.refresh_account_metadata();
                shell.reload_messages_from_vault(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn trigger_server_imap_search(&mut self, cx: &mut Context<Self>) {
        if self.server_search_in_flight {
            return;
        }
        let target = self
            .active_account_id
            .clone()
            .or_else(|| self.accounts.first().map(|a| a.id.clone()));
        let Some(acct_id) = target else {
            return;
        };
        let folder_id = self
            .folders
            .iter()
            .find(|f| f.id == self.active_folder_id && f.account_id == acct_id)
            .or_else(|| self.folders.iter().find(|f| f.account_id == acct_id))
            .map(|f| f.id.clone())
            .unwrap_or_else(|| self.active_folder_id.clone());
        let query = self.search_query.clone();
        if query.trim().is_empty() {
            self.status_note = "Enter a search query before running IMAP SEARCH.".to_owned();
            return;
        }

        self.server_search_in_flight = true;
        self.status_note = "Running explicit IMAP SEARCH on server...".to_owned();
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.run_manual_server_search(&acct_id, &folder_id, &query) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.server_search_in_flight = false;
                match res {
                    Ok(uids) => {
                        let count = uids.len();
                        shell.server_matched_uids = Some(uids.into_iter().collect());
                        shell.status_note = format!(
                            "Manual IMAP SEARCH returned {count} UIDs (logged in Outbound Ledger)"
                        );
                    }
                    Err(err) => shell.status_note = format!("IMAP SEARCH: {err}"),
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn flush_notifications_with_settings(&self) {
        let _ = self.vault.flush_pending_notifications_with_options(
            self.settings.language,
            self.settings.privacy_notifications,
            self.settings.notification_popup,
            self.settings.notification_sound,
            self.settings.notification_fullscreen_sound_only,
        );
    }

    /// Background offline auto-recovery loop: whenever any configured account is in
    /// `AccountSyncState::Offline` (e.g. after transient DNS/DoH/proxy/network blip),
    /// retries syncing it with exponential backoff (20s -> 40s -> 80s -> 120s) until
    /// it recovers to `Synced` and clears the top Offline banner automatically.
    /// Never retries `NeedsReauth` accounts (to avoid hammering invalid credentials).
    pub(crate) fn start_offline_recovery_watcher(&mut self, cx: &mut Context<Self>) {
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let mut backoff_by_acct: std::collections::HashMap<String, (std::time::Instant, u64)> =
                std::collections::HashMap::new();
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(20))
                    .await;
                let offline_ids: Vec<String> = match this.read_with(cx, |shell, _| {
                    shell
                        .accounts
                        .iter()
                        .filter(|a| {
                            a.sync_state == mail_core::presentation::AccountSyncState::Offline
                                && shell.configured_endpoint_accounts.contains(&a.id)
                        })
                        .map(|a| a.id.clone())
                        .collect()
                }) {
                    Ok(v) => v,
                    Err(_) => break,
                };
                if offline_ids.is_empty() {
                    backoff_by_acct.clear();
                    continue;
                }
                let now = std::time::Instant::now();
                let mut any_attempted = false;
                for acct_id in offline_ids {
                    if let Some((next_at, _)) = backoff_by_acct.get(&acct_id) {
                        if now < *next_at {
                            continue;
                        }
                    }
                    any_attempted = true;
                    let v = vault.clone();
                    let aid = acct_id.clone();
                    let res = cx
                        .background_executor()
                        .spawn(async move { v.sync_account_now(&aid) })
                        .await;
                    match res {
                        Ok(_) => {
                            backoff_by_acct.remove(&acct_id);
                        }
                        Err(_) => {
                            let prev_secs = backoff_by_acct
                                .get(&acct_id)
                                .map(|(_, s)| *s)
                                .unwrap_or(10);
                            let next_secs = (prev_secs * 2).min(120);
                            backoff_by_acct.insert(
                                acct_id,
                                (
                                    std::time::Instant::now() + Duration::from_secs(next_secs),
                                    next_secs,
                                ),
                            );
                        }
                    }
                }
                if any_attempted {
                    let _ = this.update(cx, |shell, cx| {
                        shell.flush_notifications_with_settings();
                        shell.refresh_account_metadata();
                        shell.reload_messages_from_vault(cx);
                        shell.trigger_prerender_new_mail(cx);
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    pub(crate) fn restart_idle_watcher(&mut self, cx: &mut Context<Self>) {
        self.idle_watch_generation = self.idle_watch_generation.saturating_add(1);
        if !self.settings.auto_sync_idle {
            return;
        }
        let gen = self.idle_watch_generation;
        let acct_ids = self.vault.list_configured_endpoint_account_ids();
        if acct_ids.is_empty() {
            return;
        }

        // Spawn one independent background watcher per configured account so:
        // 1) Multiple accounts (e.g. Gmail + 163 + domain) watch concurrently without starving each other.
        // 2) An error/backoff on one account never delays Gmail or other healthy accounts.
        // 3) Each IDLE timeout / non-IDLE cycle also performs a lightweight incremental sync catch-all,
        //    so new mail arriving between IDLE windows is never missed.
        for (idx, acct_id) in acct_ids.into_iter().enumerate() {
            let vault = self.vault.clone();
            cx.spawn(async move |this, cx| {
                // Slight stagger on startup to avoid thundering herd across many accounts.
                if idx > 0 {
                    cx.background_executor()
                        .timer(Duration::from_millis((idx as u64 * 400).min(4000)))
                        .await;
                }
                let mut backoff_secs = 15u64;
                loop {
                    let still_active = this
                        .read_with(cx, |shell, _| {
                            shell.settings.auto_sync_idle && shell.idle_watch_generation == gen
                        })
                        .unwrap_or(false);
                    if !still_active {
                        break;
                    }

                    let v_idle = vault.clone();
                    let acct_idle = acct_id.clone();
                    let idle_res = cx
                        .background_executor()
                        .spawn(async move {
                            v_idle.watch_inbox_idle_once(&acct_idle, Duration::from_secs(45))
                        })
                        .await;

                    let should_sync = match idle_res {
                        Ok(IdleWatchOutcome::NewMailDetected) => {
                            backoff_secs = 15;
                            true
                        }
                        Ok(IdleWatchOutcome::TimedOut) => {
                            // Guaranteed catch-all incremental sync after each 45s IDLE window
                            // so mail that arrived during reconnect/gap is always picked up.
                            backoff_secs = 15;
                            true
                        }
                        Ok(IdleWatchOutcome::IdleNotSupported) => {
                            backoff_secs = 15;
                            cx.background_executor().timer(Duration::from_secs(45)).await;
                            true
                        }
                        Err(_) => {
                            let _ = this.update(cx, |shell, cx| {
                                shell.refresh_outbound_ledger();
                                cx.notify();
                            });
                            cx.background_executor()
                                .timer(Duration::from_secs(backoff_secs))
                                .await;
                            backoff_secs = (backoff_secs * 2).min(120);
                            false
                        }
                    };

                    if !should_sync {
                        continue;
                    }

                    let still_active = this
                        .read_with(cx, |shell, _| {
                            shell.settings.auto_sync_idle && shell.idle_watch_generation == gen
                        })
                        .unwrap_or(false);
                    if !still_active {
                        break;
                    }

                    let v_sync = vault.clone();
                    let acct_sync = acct_id.clone();
                    let sync_res = cx
                        .background_executor()
                        .spawn(async move { v_sync.sync_account_now(&acct_sync) })
                        .await;
                    let _ = this.update(cx, |shell, cx| {
                        if shell.idle_watch_generation != gen {
                            return;
                        }
                        if let Ok(msg) = sync_res {
                            if matches!(idle_res, Ok(IdleWatchOutcome::NewMailDetected)) {
                                shell.status_note = format!("IDLE push -> {msg}");
                            }
                        }
                        shell.flush_notifications_with_settings();
                        shell.refresh_account_metadata();
                        shell.reload_messages_from_vault(cx);
                        shell.trigger_prerender_new_mail(cx);
                        cx.notify();
                    });
                }
            })
            .detach();
        }
    }

    pub(crate) fn start_wizard_oauth_login(&mut self, cx: &mut Context<Self>) {
        if self.wizard.oauth_in_flight {
            return;
        }
        let email = self.wizard.email.trim().to_owned();
        if email.is_empty() || !email.contains('@') {
            self.wizard.feedback_note = "Enter a valid Email address first.".to_owned();
            cx.notify();
            return;
        }
        let client_id = self.wizard.secret_or_client_id.trim().to_owned();
        if client_id.is_empty() {
            self.wizard.feedback_note = "Enter your OAuth2 Client ID first.".to_owned();
            cx.notify();
            return;
        }
        let imap_port = match self
            .wizard
            .imap_port_text
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
        {
            Some(p) => p,
            None => {
                self.wizard.feedback_note = "Enter a valid IMAP port (1–65535).".to_owned();
                cx.notify();
                return;
            }
        };
        let smtp_port = match self
            .wizard
            .smtp_port_text
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
        {
            Some(p) => p,
            None => {
                self.wizard.feedback_note = "Enter a valid SMTP port (1–65535).".to_owned();
                cx.notify();
                return;
            }
        };
        self.wizard.imap_port = imap_port;
        self.wizard.smtp_port = smtp_port;
        let custom_label = Some(self.wizard.label.as_str()).filter(|s| !s.trim().is_empty());
        let acct_id = match self.vault.save_or_update_configured_account_with_label(
            self.wizard.editing_account_id.as_deref(),
            custom_label,
            &self.wizard.provider_id,
            &email,
            &self.wizard.imap_host,
            imap_port,
            &self.wizard.smtp_host,
            smtp_port,
            self.wizard.auth_mode,
            Some(client_id.clone()),
            "",
            self.wizard.gmail_testing_mode,
            self.wizard.sent_policy_override.clone(),
        ) {
            Ok(id) => id,
            Err(err) => {
                self.wizard.feedback_note = err;
                cx.notify();
                return;
            }
        };

        let session = match self.vault.start_oauth2_pkce_session(
            &self.wizard.provider_id,
            &client_id,
            self.wizard.gmail_testing_mode,
        ) {
            Ok(s) => s,
            Err(err) => {
                self.wizard.feedback_note = err;
                cx.notify();
                return;
            }
        };

        let insp = mail_security::url_guard::inspect_outbound_link(
            &session.authorize_url,
            &session.authorize_url,
        );
        let Some(safe_url) = insp
            .safe_open_url
            .filter(|u| insp.allowed && u.starts_with("https://"))
        else {
            self.wizard.feedback_note =
                "Blocked non-HTTPS OAuth2 authorization URL by security policy.".to_owned();
            cx.notify();
            return;
        };

        cx.open_url(&safe_url);
        let cancel = Arc::new(AtomicBool::new(false));
        self.oauth_cancel = Some(Arc::clone(&cancel));
        self.wizard.oauth_in_flight = true;
        self.wizard.oauth_authorize_url = Some(safe_url);
        self.wizard.feedback_note = format!(
            "Waiting for browser callback at {} (up to 180s)...",
            session.redirect_uri
        );
        let testing_mode = self.wizard.gmail_testing_mode;
        let vault = self.vault.clone();
        let acct_done = acct_id.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    vault.complete_oauth2_pkce_login(
                        &session,
                        &acct_done,
                        &email,
                        testing_mode,
                        &cancel,
                        Duration::from_secs(180),
                    )
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.wizard.oauth_in_flight = false;
                shell.wizard.oauth_authorize_url = None;
                shell.oauth_cancel = None;
                shell.refresh_account_metadata();
                match res {
                    Ok(msg) => {
                        shell.active_account_id = Some(acct_id.clone());
                        shell.wizard.open = false;
                        shell.wizard.editing_account_id = None;
                        shell.status_note = msg;
                        shell.trigger_account_sync(acct_id, cx);
                    }
                    Err(err) => {
                        shell.wizard.feedback_note = err;
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn cancel_wizard_oauth_login(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = &self.oauth_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        self.wizard.feedback_note = "Cancelling OAuth2 browser login...".to_owned();
        cx.notify();
    }

    pub(crate) fn retry_pending_outbound_async(&mut self, cx: &mut Context<Self>) {
        let vault = self.vault.clone();
        self.status_note = "Retrying pending outbound SMTP / APPEND items...".to_owned();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.retry_pending_outbound_now() })
                .await;
            let _ = this.update(cx, |shell, cx| {
                match res {
                    Ok(rep) => {
                        shell.status_note = format!(
                            "Outbound retry: {} completed, {} smtp_sent, {} appended, {} failed",
                            rep.completed, rep.smtp_sent, rep.imap_appended, rep.failed
                        );
                    }
                    Err(err) => shell.status_note = format!("Outbound retry error: {err}"),
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn trigger_update_check(&mut self, cx: &mut Context<Self>) {
        if self.update_checking {
            return;
        }
        let manifest_url = self.settings.update_manifest_url.trim().to_owned();
        if manifest_url.is_empty() {
            self.update_note = Some(
                "Enter a signed HTTPS update manifest URL first (zero network request made)."
                    .to_owned(),
            );
            cx.notify();
            return;
        }
        self.update_checking = true;
        self.update_note = Some("Verifying signed HTTPS update manifest...".to_owned());
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.check_for_updates_now(&manifest_url) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.update_checking = false;
                match res {
                    Ok(UpdateCheckVerdict::UpToDate {
                        current_version,
                        current_seq,
                    }) => {
                        let msg = format!(
                            "Up to date: v{current_version} (release_seq={current_seq}, Ed25519 verified)"
                        );
                        shell.available_update = None;
                        shell.update_note = Some(msg.clone());
                        shell.status_note = msg;
                    }
                    Ok(UpdateCheckVerdict::UpdateAvailable { manifest, .. }) => {
                        let msg = format!(
                            "Verified update available: v{} (release_seq={}): {}",
                            manifest.version, manifest.release_seq, manifest.notes_summary
                        );
                        shell.available_update = Some(manifest);
                        shell.update_note = Some(msg.clone());
                        shell.status_note = msg;
                    }
                    Err(err) => {
                        let msg = format!("Update check rejected/failed: {err}");
                        shell.available_update = None;
                        shell.update_note = Some(msg.clone());
                        shell.status_note = msg;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn download_verified_update_via_dialog(&mut self, cx: &mut Context<Self>) {
        if self.update_downloading {
            return;
        }
        let Some(artifact) = self
            .available_update
            .as_ref()
            .and_then(select_platform_artifact)
            .cloned()
        else {
            self.update_note = Some(
                "No matching platform release artifact in the current verified manifest."
                    .to_owned(),
            );
            cx.notify();
            return;
        };
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select destination directory for verified Tmail update package".into()),
        });
        let vault = self.vault.clone();
        self.update_downloading = true;
        self.update_note = Some(format!(
            "Downloading & verifying {} (SHA-256 + Ed25519)...",
            artifact.filename
        ));
        cx.notify();
        cx.spawn(async move |this, cx| {
            let dir = match rx.await {
                Ok(Ok(Some(mut dirs))) if !dirs.is_empty() => dirs.remove(0),
                Ok(Ok(_)) => {
                    let _ = this.update(cx, |shell, cx| {
                        shell.update_downloading = false;
                        shell.update_note = Some("Update package download canceled.".to_owned());
                        cx.notify();
                    });
                    return;
                }
                Ok(Err(_)) | Err(_) => std::env::current_dir()
                    .unwrap_or_else(|_| std::env::temp_dir())
                    .join(".cache/tmail-updates"),
            };
            let res = cx
                .background_executor()
                .spawn(async move { vault.download_and_verify_update_artifact(&artifact, &dir) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.update_downloading = false;
                match res {
                    Ok(path) => {
                        let msg = format!(
                            "Verified update saved (SHA-256 + Ed25519 OK): {}",
                            path.display()
                        );
                        shell.update_note = Some(msg.clone());
                        shell.status_note = msg;
                    }
                    Err(err) => {
                        let msg = format!("Update download rejected/failed: {err}");
                        shell.update_note = Some(msg.clone());
                        shell.status_note = msg;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn toggle_vault_pw_visibility(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.vault_pw_show = !self.vault_pw_show;
        let masked = !self.vault_pw_show;
        self.vault_cur_pw_input
            .update(cx, |s, cx| s.set_masked(masked, window, cx));
        self.vault_new_pw_input
            .update(cx, |s, cx| s.set_masked(masked, window, cx));
        self.vault_confirm_pw_input
            .update(cx, |s, cx| s.set_masked(masked, window, cx));
        cx.notify();
    }

    pub(crate) fn clear_vault_pw_inputs(&self, window: &mut Window, cx: &mut Context<Self>) {
        self.vault_cur_pw_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.vault_new_pw_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.vault_confirm_pw_input
            .update(cx, |s, cx| s.set_value("", window, cx));
    }

    pub(crate) fn apply_master_password_from_settings(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.vault_pw_busy {
            return;
        }
        let was_enabled = self.vault.posture.user_master_password;
        let cur_pw = Zeroizing::new(self.vault_cur_pw_input.read(cx).value().to_string());
        let new_pw = Zeroizing::new(self.vault_new_pw_input.read(cx).value().to_string());
        let confirm_pw = Zeroizing::new(self.vault_confirm_pw_input.read(cx).value().to_string());
        if was_enabled && cur_pw.is_empty() {
            self.vault_pw_note = Some((
                BadgeTone::Warning,
                "Enter your current Master Password first.".to_owned(),
            ));
            cx.notify();
            return;
        }
        if new_pw.chars().count() < 8 {
            self.vault_pw_note = Some((
                BadgeTone::Warning,
                "New Master Password must be at least 8 characters.".to_owned(),
            ));
            cx.notify();
            return;
        }
        if new_pw.as_str() != confirm_pw.as_str() {
            self.vault_pw_note = Some((
                BadgeTone::Warning,
                "New Master Password and confirmation do not match.".to_owned(),
            ));
            cx.notify();
            return;
        }
        self.clear_vault_pw_inputs(window, cx);
        self.vault_pw_busy = true;
        self.vault_pw_note = Some((
            BadgeTone::Info,
            "Deriving Argon2id key-wrapping envelope & verifying mutual exclusion...".to_owned(),
        ));
        let mut vault_clone = self.vault.clone();
        let cur_opt = (!cur_pw.is_empty()).then(|| cur_pw.to_string());
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    vault_clone.enable_or_rotate_master_password(cur_opt.as_deref(), &new_pw)
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.vault_pw_busy = false;
                match res {
                    Ok(posture) => {
                        let msg = if was_enabled {
                            "Rotated Master Password envelope (Argon2id + ChaCha20-Poly1305); existing encrypted data preserved."
                        } else {
                            "Master Password enabled & OS Keyring secret purged cleanly."
                        };
                        shell.vault.posture = posture;
                        shell.vault_pw_editor_open = false;
                        shell.vault_pw_note = Some((BadgeTone::Info, msg.to_owned()));
                        shell.status_note = msg.to_owned();
                    }
                    Err(err) => {
                        shell.vault_pw_note = Some((BadgeTone::Danger, err.clone()));
                        shell.status_note = format!("Master password failed: {err}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn switch_vault_to_os_keyring_from_settings(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.vault_pw_busy {
            return;
        }
        let cur_pw = Zeroizing::new(self.vault_cur_pw_input.read(cx).value().to_string());
        if cur_pw.is_empty() {
            self.vault_pw_note = Some((
                BadgeTone::Warning,
                "Enter your current Master Password before switching back to OS Keyring."
                    .to_owned(),
            ));
            cx.notify();
            return;
        }
        self.clear_vault_pw_inputs(window, cx);
        self.vault_pw_busy = true;
        self.vault_pw_note = Some((
            BadgeTone::Info,
            "Verifying Master Password and storing wrapped master key in OS Keyring...".to_owned(),
        ));
        let mut vault_clone = self.vault.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault_clone.disable_master_password_to_os_keyring(&cur_pw) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.vault_pw_busy = false;
                match res {
                    Ok(posture) => {
                        shell.vault.posture = posture;
                        shell.vault_pw_editor_open = false;
                        let msg =
                            "Switched back to OS Keyring auto-unlock (master password envelope cleared)."
                                .to_owned();
                        shell.vault_pw_note = Some((BadgeTone::Info, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(err) => {
                        shell.vault_pw_note = Some((BadgeTone::Danger, err.clone()));
                        shell.status_note = format!("Switch to OS Keyring failed: {err}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn request_lock_vault(&mut self, cx: &mut Context<Self>) {
        if !self.vault.posture.user_master_password {
            self.open_settings_tab(cx);
            self.vault_pw_editor_open = true;
            self.vault_pw_note = Some((
                BadgeTone::Info,
                "Set a Master Password below before locking the vault.".to_owned(),
            ));
            self.status_note = "Configure Master Password in Settings before locking.".to_owned();
            cx.notify();
            return;
        }
        self.idle_watch_generation = self.idle_watch_generation.saturating_add(1);
        if let Some(cancel) = self.oauth_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some(cb) = self.on_lock_vault.as_ref() {
            cb(cx);
        }
    }

    pub(crate) fn apply_theme_settings(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let effective_dark = self.settings.effective_dark_mode(self.system_is_dark);
        self.is_dark = effective_dark;
        self.settings.dark_mode = effective_dark;
        self.monochrome_folder_icons = self.settings.monochrome_folder_icons;
        apply_theme_config_scaled(
            effective_dark,
            self.settings.high_contrast || self.cli_high_contrast,
            f32::from(self.settings.radius_base),
            self.settings.ui_zoom_percent,
            window,
            cx,
        );
        self.persist_settings();
    }

    pub(crate) fn set_theme_preference(
        &mut self,
        pref: ThemePreference,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        self.settings.theme_mode = Some(pref);
        let prev_dark_html = self.settings.dark_html_adapt;
        self.apply_theme_settings(window, cx);
        self.settings.dark_html_adapt = self.is_dark;
        self.persist_settings();
        if self.settings.dark_html_adapt != prev_dark_html {
            self.dispatch_selected_render(cx);
        }
        self.status_note = match pref {
            ThemePreference::System => "Theme mode: Follow System".to_owned(),
            ThemePreference::Light => "Theme mode: Light".to_owned(),
            ThemePreference::Dark => "Theme mode: Dark".to_owned(),
        };
        cx.notify();
    }

    pub(crate) fn toggle_explicit_theme(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let next = if self.is_dark {
            ThemePreference::Light
        } else {
            ThemePreference::Dark
        };
        self.set_theme_preference(next, window, cx);
    }

    pub(crate) fn set_ui_zoom(
        &mut self,
        next_pct: u16,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let clamped = next_pct.clamp(90, 150);
        self.settings.ui_zoom_percent = clamped;
        self.apply_theme_settings(window, cx);
        self.status_note = format!("UI scale set to {clamped}%");
        cx.notify();
    }

    pub(crate) fn cycle_reading_pane_layout(&mut self, cx: &mut Context<Self>) {
        self.settings.reading_pane_layout = match self.settings.reading_pane_layout {
            ReadingPaneLayout::Right => ReadingPaneLayout::Bottom,
            ReadingPaneLayout::Bottom => ReadingPaneLayout::Off,
            ReadingPaneLayout::Off => ReadingPaneLayout::Right,
        };
        self.persist_settings();
        self.status_note = format!("Reading pane: {:?}", self.settings.reading_pane_layout);
        cx.notify();
    }

    pub(crate) fn handle_horizontal_pane_resize(
        &mut self,
        sizes: &[Pixels],
        bp: ResponsiveBreakpoint,
        cx: &mut Context<Self>,
    ) {
        if bp != ResponsiveBreakpoint::Xl {
            return;
        }
        let scale = (f32::from(self.settings.ui_zoom_percent.clamp(90, 150)) / 100.0).max(0.5);
        let mut changed = false;
        if self.show_sidebar {
            if let Some(&sb) = sizes.first() {
                let raw_px: f32 = sb.into();
                if raw_px >= 100.0 {
                    let clamped = clamp_sidebar_width_px((raw_px / scale).round() as u16);
                    if clamped != self.settings.sidebar_width_px {
                        self.settings.sidebar_width_px = clamped;
                        changed = true;
                    }
                }
            }
        }
        if self.settings.reading_pane_layout == ReadingPaneLayout::Right {
            if let Some(&lw) = sizes.get(1) {
                let raw_px: f32 = lw.into();
                if raw_px >= 150.0 {
                    let clamped = clamp_list_width_px((raw_px / scale).round() as u16);
                    if clamped != self.settings.list_width_px {
                        self.settings.list_width_px = clamped;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.persist_settings();
            cx.notify();
        }
    }

    pub(crate) fn active_sender_account(&self, preferred_id: Option<&str>) -> (String, String) {
        let found = preferred_id
            .and_then(|id| self.accounts.iter().find(|a| a.id == id))
            .or_else(|| {
                self.active_account_id
                    .as_deref()
                    .and_then(|id| self.accounts.iter().find(|a| a.id == id))
            })
            .or_else(|| self.accounts.first());
        match found {
            Some(acct) => (acct.id.clone(), acct.email.clone()),
            None => ("acc-demo".to_owned(), "sec-ops@corp.invalid".to_owned()),
        }
    }

    pub(crate) fn known_domains_for(&self, account_id: &str) -> HashSet<String> {
        self.vault
            .list_known_contact_domains(account_id)
            .unwrap_or_default()
    }

    fn launch_composer_state(
        &mut self,
        comp: ComposerState,
        focus_body: bool,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        self.saved_drafts = self.vault.list_drafts(None).unwrap_or_default();
        if !self.settings.compose_in_tab {
            match crate::composer_window::open_standalone_composer_window(
                cx.entity().downgrade(),
                self.vault.clone(),
                comp,
                focus_body,
                self.settings.clone(),
                self.cli_high_contrast,
                self.accounts.clone(),
                self.saved_drafts.clone(),
                self.pgp_keys.clone(),
                self.smime_certs.clone(),
                cx,
            ) {
                Ok(()) => {
                    self.status_note = "Opened standalone encrypted composer window.".to_owned();
                }
                Err(err) => {
                    self.status_note = err;
                }
            }
            cx.notify();
            return;
        }
        self.composer = Some(comp);
        self.active_tab = ActiveTab::Composer;
        if let Some(win) = window {
            self.sync_composer_inputs_and_focus(focus_body, win, cx);
        }
        cx.notify();
    }

    pub(crate) fn open_new_composer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (account_id, from_email) = self.active_sender_account(None);
        let known_domains = self.known_domains_for(&account_id);
        let comp = ComposerState::new_blank(account_id, from_email, known_domains);
        self.launch_composer_state(comp, false, Some(window), cx);
    }

    pub(crate) fn open_new_composer_no_win(&mut self, cx: &mut Context<Self>) {
        let (account_id, from_email) = self.active_sender_account(None);
        let known_domains = self.known_domains_for(&account_id);
        let mut comp = ComposerState::new_blank(account_id.clone(), from_email, known_domains);
        if let Ok(ident) = self.vault.get_account_identity(&account_id) {
            if ident.signature_enabled && !ident.signature_text.trim().is_empty() {
                comp.body_text = format!("\n\n--\n{}", ident.signature_text.trim());
            }
        }
        self.pending_sync_compose_inputs = true;
        self.launch_composer_state(comp, false, None, cx);
    }

    pub(crate) fn current_stage1_plain_or_preview(&self, msg: &MessageRecord) -> String {
        if self.selected_msg_id == msg.id {
            if let Some(res) = self.latest_render.as_ref() {
                if !res.stage1.plain_text.is_empty() {
                    return res.stage1.plain_text.clone();
                }
            }
        }
        msg.preview.clone()
    }

    fn build_reply_composer_state(&self, reply_all: bool) -> Option<ComposerState> {
        let msg = self.current_message()?.clone();
        let (account_id, from_email) = self.active_sender_account(Some(&msg.account_id));
        let known_domains = self.known_domains_for(&account_id);
        let stage1_plain = self.current_stage1_plain_or_preview(&msg);
        let to_emails = vec![msg.sender_address.clone()];
        let cc_emails: Vec<String> = if reply_all {
            let parsed: Vec<String> =
                serde_json::from_str(&msg.recipients_json).unwrap_or_default();
            parsed
                .into_iter()
                .filter(|addr| {
                    addr.contains('@')
                        && !addr.eq_ignore_ascii_case(&from_email)
                        && !addr.eq_ignore_ascii_case(&msg.sender_address)
                })
                .collect()
        } else {
            Vec::new()
        };
        let in_reply_to = msg
            .message_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|id| {
                if id.starts_with('<') && id.ends_with('>') {
                    id.to_owned()
                } else {
                    format!("<{id}>")
                }
            })
            .or_else(|| {
                (!msg.thread_id.trim().is_empty())
                    .then(|| format!("<{}@local.tmail>", msg.thread_id))
            });
        let references = match (msg.references_header.as_deref(), in_reply_to.as_deref()) {
            (Some(refs), Some(irt)) if !refs.trim().is_empty() => {
                if refs.contains(irt) {
                    Some(refs.trim().to_owned())
                } else {
                    Some(format!("{} {irt}", refs.trim()))
                }
            }
            (Some(refs), None) if !refs.trim().is_empty() => Some(refs.trim().to_owned()),
            (_, Some(irt)) => Some(irt.to_owned()),
            _ => None,
        };
        let mut comp = ComposerState::for_reply(
            account_id.clone(),
            from_email,
            msg.id,
            to_emails,
            cc_emails,
            &msg.subject,
            &msg.sender_address,
            &stage1_plain,
            in_reply_to,
            references,
            known_domains,
        );
        if let Ok(ident) = self.vault.get_account_identity(&account_id) {
            if ident.signature_enabled && !ident.signature_text.trim().is_empty() {
                comp.body_text = format!("\n\n--\n{}{}", ident.signature_text.trim(), comp.body_text);
            }
        }
        Some(comp)
    }

    pub(crate) fn open_reply_composer(
        &mut self,
        reply_all: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(comp) = self.build_reply_composer_state(reply_all) {
            self.launch_composer_state(comp, true, Some(window), cx);
        }
    }

    pub(crate) fn open_reply_composer_no_win(&mut self, reply_all: bool, cx: &mut Context<Self>) {
        if let Some(comp) = self.build_reply_composer_state(reply_all) {
            self.launch_composer_state(comp, true, None, cx);
        }
    }

    fn build_forward_composer_state(&self) -> Option<ComposerState> {
        let msg = self.current_message()?.clone();
        let (account_id, from_email) = self.active_sender_account(Some(&msg.account_id));
        let known_domains = self.known_domains_for(&account_id);
        let stage1_plain = self.current_stage1_plain_or_preview(&msg);
        let mut attachments = Vec::new();
        let mut blocked_notice: Option<String> = None;
        let persisted_attachments = self.vault.list_attachments(&msg.id).unwrap_or_default();
        for att in &persisted_attachments {
            match self.vault.evaluate_attachment_forward(att.scan_state) {
                ForwardAttachmentDecision::BlockedInfected { reason } => {
                    blocked_notice = Some(reason);
                }
                ForwardAttachmentDecision::RequireConfirmation { .. }
                | ForwardAttachmentDecision::Allowed => {
                    attachments.push(ComposeAttachmentInput {
                        filename: att.filename.clone(),
                        mime_type: att.mime_type.clone(),
                        size_bytes: att.size_bytes,
                        source_blob_uuid: att.blob_uuid.clone(),
                        inline_bytes: Vec::new(),
                        keep_image_metadata: !self.settings.strip_exif_default,
                        scan_state: att.scan_state,
                    });
                }
            }
        }
        let mut comp = ComposerState::for_forward(
            account_id,
            from_email,
            msg.id,
            &msg.subject,
            &msg.sender_address,
            &stage1_plain,
            attachments,
            known_domains,
        );
        if let Some(reason) = blocked_notice {
            comp.error_note = Some(format!("Excluded infected attachment: {reason}"));
        }
        Some(comp)
    }

    pub(crate) fn open_forward_composer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(comp) = self.build_forward_composer_state() {
            self.launch_composer_state(comp, false, Some(window), cx);
        }
    }

    pub(crate) fn open_forward_composer_no_win(&mut self, cx: &mut Context<Self>) {
        if let Some(comp) = self.build_forward_composer_state() {
            self.launch_composer_state(comp, false, None, cx);
        }
    }

    pub(crate) fn save_current_draft_now(&mut self, cx: &mut Context<Self>) {
        let Some(comp) = self.composer.as_mut() else {
            return;
        };
        let to = comp.parsed_to();
        let cc = comp.parsed_cc();
        let bcc = comp.parsed_bcc();
        let atts = comp.draft_attachment_entries();
        match self.vault.save_encrypted_draft(
            comp.draft_id.as_deref(),
            &comp.account_id,
            comp.reply_to_message_id.as_deref(),
            comp.in_reply_to.as_deref(),
            comp.references.as_deref(),
            &to,
            &cc,
            &bcc,
            &comp.subject,
            comp.body_mode,
            &comp.body_text,
            &atts,
            self.settings.utc_date_enabled,
            self.settings.strip_exif_default,
        ) {
            Ok(draft) => {
                comp.draft_id = Some(draft.id.clone());
                comp.autosave_status = format!("Encrypted draft saved ({})", draft.id);
                self.saved_drafts = self.vault.list_drafts(None).unwrap_or_default();
            }
            Err(err) => {
                comp.autosave_status = format!("Draft save failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn schedule_draft_autosave(&mut self, cx: &mut Context<Self>) {
        let Some(comp) = self.composer.as_mut() else {
            return;
        };
        comp.autosave_gen = comp.autosave_gen.saturating_add(1);
        let gen = comp.autosave_gen;
        comp.autosave_status = "Saving encrypted draft (2s debounce)...".to_owned();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = this.update(cx, |shell, cx| {
                let matches = shell
                    .composer
                    .as_ref()
                    .is_some_and(|c| c.autosave_gen == gen);
                if matches {
                    shell.save_current_draft_now(cx);
                }
            });
        })
        .detach();
    }

    pub(crate) fn attach_files_via_dialog(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Attach files to encrypted draft".into()),
        });
        let strip_exif = self.settings.strip_exif_default;
        cx.spawn(async move |this, cx| {
            let picked = rx.await;
            let paths = match picked {
                Ok(Ok(Some(paths))) => paths,
                Ok(Ok(None)) => return,
                Ok(Err(err)) => {
                    let _ = this.update(cx, |shell, cx| {
                        shell.status_note = format!("File picker unavailable: {err}");
                        cx.notify();
                    });
                    return;
                }
                Err(_) => return,
            };

            let loaded = cx
                .background_executor()
                .spawn(async move {
                    let mut added = Vec::new();
                    let mut errors = Vec::new();
                    for path in paths {
                        let fname = path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(sanitize_suggested_filename)
                            .unwrap_or_else(|| "attachment.bin".to_owned());
                        let meta = match std::fs::metadata(&path) {
                            Ok(m) => m,
                            Err(e) => {
                                errors.push(format!("{fname}: {e}"));
                                continue;
                            }
                        };
                        if meta.len() as usize > MAX_LOCAL_ATTACHMENT_BYTES {
                            errors.push(format!("{fname}: exceeds 25 MiB limit"));
                            continue;
                        }
                        let bytes = match std::fs::read(&path) {
                            Ok(b) => b,
                            Err(e) => {
                                errors.push(format!("{fname}: {e}"));
                                continue;
                            }
                        };
                        let mime = infer_local_attachment_mime(&fname, &bytes).to_owned();
                        let scan = scan_attachment_bytes(&fname, &bytes, &ScannerConfig::default());
                        if scan.state == ScanState::Infected {
                            errors.push(format!(
                                "{fname}: BLOCKED (AV detected {:?})",
                                scan.threat_name
                            ));
                            continue;
                        }
                        added.push(ComposeAttachmentInput {
                            filename: fname,
                            mime_type: mime,
                            size_bytes: bytes.len() as u64,
                            source_blob_uuid: None,
                            inline_bytes: bytes,
                            keep_image_metadata: !strip_exif,
                            scan_state: scan.state,
                        });
                    }
                    (added, errors)
                })
                .await;

            let _ = this.update(cx, |shell, cx| {
                let (added, errors) = loaded;
                let count = added.len();
                if let Some(comp) = shell.composer.as_mut() {
                    comp.attachments.extend(added);
                    if !errors.is_empty() {
                        comp.error_note = Some(errors.join("; "));
                    }
                }
                if count > 0 {
                    shell.schedule_draft_autosave(cx);
                    shell.status_note = format!("Attached {count} local file(s) to draft.");
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn start_attachment_scan_async(
        &mut self,
        attachment_id: String,
        cx: &mut Context<Self>,
    ) {
        let lang = self.settings.language;
        if !self.scanning_attachments.insert(attachment_id.clone()) {
            self.status_note = mail_core::presentation::tr(
                lang,
                "Attachment scan is already running in the background…",
                "该附件正在后台扫描中，请稍候…",
            )
            .to_owned();
            cx.notify();
            return;
        }
        if let Some(modal) = self.open_check_modal.as_mut() {
            if modal.attachment_id == attachment_id {
                modal.is_scanning = true;
                modal.can_scan = false;
            }
        }
        self.status_note = mail_core::presentation::tr(
            lang,
            "Scanning attachment in background (UI stays responsive)…",
            "正在后台扫描附件（界面不会卡顿）…",
        )
        .to_owned();
        cx.notify();

        let vault = self.vault.clone();
        let att_id_bg = attachment_id.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.scan_attachment_now(&att_id_bg) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.scanning_attachments.remove(&attachment_id);
                let cur_lang = shell.settings.language;
                match res {
                    Ok(rep) => {
                        shell.active_attachments =
                            load_attachment_metas(&shell.vault, &shell.selected_msg_id);
                        shell.quarantine_entries = shell
                            .vault
                            .list_quarantined_attachments()
                            .unwrap_or_default();
                        shell.reload_messages_from_vault(cx);
                        shell.status_note = if cur_lang.is_zh() {
                            format!(
                                "附件扫描完成（{}）：{}",
                                mail_core::presentation::scan_state_label(cur_lang, rep.state),
                                rep.detail
                            )
                        } else {
                            format!("Scan {:?}: {}", rep.state, rep.detail)
                        };
                    }
                    Err(e) => {
                        shell.status_note = if cur_lang.is_zh() {
                            format!("附件扫描失败：{e}")
                        } else {
                            format!("Attachment scan error: {e}")
                        };
                    }
                }
                if let Some(existing) = shell.open_check_modal.clone() {
                    if existing.attachment_id == attachment_id {
                        shell.open_attachment_policy_check_modal(
                            &existing.message_id,
                            &existing.part_id,
                            &existing.attachment_id,
                            cx,
                        );
                        return;
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn start_pdf_preview_async(
        &mut self,
        message_id: String,
        account_id: String,
        attachment_id: String,
        part_id: String,
        cx: &mut Context<Self>,
    ) {
        let lang = self.settings.language;
        if self.previewing_pdf_attachment.as_deref() == Some(attachment_id.as_str()) {
            return;
        }
        self.previewing_pdf_attachment = Some(attachment_id.clone());
        self.status_note = mail_core::presentation::tr(
            lang,
            "Rendering sandboxed PDF preview in background…",
            "正在后台沙箱解析并渲染 PDF 预览…",
        )
        .to_owned();
        cx.notify();

        let vault = self.vault.clone();
        let supervisor = self.supervisor.clone();
        let dark = self.settings.dark_html_adapt;
        let vw = self.last_reader_viewport_w;
        let msg_id_bg = message_id.clone();
        let part_id_bg = part_id.clone();
        let att_id_bg = attachment_id.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let (fname, bytes) =
                        vault.load_pdf_bytes_for_preview(&msg_id_bg, &part_id_bg)?;
                    let mut guard = supervisor
                        .lock()
                        .map_err(|_| "Worker supervisor lock poisoned".to_owned())?;
                    guard.preview_pdf_attachment(&crate::worker_client::PdfPreviewJobInput {
                        account_id: &account_id,
                        attachment_id: &att_id_bg,
                        filename: &fname,
                        raw_pdf: &bytes,
                        viewport_width_px: vw,
                        scale_factor_milli: 1000,
                        dark_mode_adapt: dark,
                    })
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                if shell.previewing_pdf_attachment.as_deref() == Some(attachment_id.as_str()) {
                    shell.previewing_pdf_attachment = None;
                }
                let cur_lang = shell.settings.language;
                match res {
                    Ok(pdf_res) => {
                        shell.status_note = if cur_lang.is_zh() {
                            format!(
                                "沙箱 PDF 预览就绪：共 {} 页，剥离 {} 项主动内容",
                                pdf_res.result.page_count,
                                pdf_res.result.stripped_threats.len()
                            )
                        } else {
                            format!(
                                "Sandboxed PDF preview: {} page(s), {} stripped threats",
                                pdf_res.result.page_count,
                                pdf_res.result.stripped_threats.len()
                            )
                        };
                        shell.active_pdf_preview = Some((message_id, pdf_res));
                    }
                    Err(e) => {
                        shell.status_note = if cur_lang.is_zh() {
                            format!("沙箱 PDF 预览失败：{e}")
                        } else {
                            format!("Sandboxed PDF preview error: {e}")
                        };
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn open_attachment_policy_check_modal(
        &mut self,
        message_id: &str,
        part_id: &str,
        attachment_id: &str,
        cx: &mut Context<Self>,
    ) {
        use mail_security::attachment_policy::OpenPolicyDecision;

        let is_scanning = self.scanning_attachments.contains(attachment_id);
        let meta = self
            .active_attachments
            .iter()
            .find(|a| a.part_id == part_id)
            .cloned();
        let filename = meta
            .as_ref()
            .map(|m| m.filename.clone())
            .unwrap_or_else(|| part_id.to_owned());
        let mime_type = meta
            .as_ref()
            .map(|m| m.mime_type.clone())
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let size_bytes = meta.as_ref().map(|m| m.size_bytes).unwrap_or(0);
        let scan_engine = meta.as_ref().and_then(|m| m.scan_engine.clone());
        let scan_state = meta
            .as_ref()
            .map(|m| m.scan_state)
            .unwrap_or(ScanState::Unscanned);
        let scan_detail = meta.as_ref().and_then(|m| m.scan_detail.clone());

        let (
            decision_tone,
            decision_title_en,
            decision_title_zh,
            decision_detail_en,
            decision_detail_zh,
            can_save,
        ) = if is_scanning {
            (
                BadgeTone::Warning,
                "Background Scan In Progress".to_owned(),
                "后台杀毒扫描进行中".to_owned(),
                "Antivirus scanning is running in the background. Wait for verification before saving or opening.".to_owned(),
                "杀毒引擎正在后台扫描该附件，尚未完成验证。建议等待扫描结束后再保存或打开。".to_owned(),
                true,
            )
        } else {
            match self.vault.evaluate_attachment_open(attachment_id) {
                Ok(OpenPolicyDecision::BlockedInfected { reason }) => (
                    BadgeTone::Danger,
                    "Blocked: Infected Attachment".to_owned(),
                    "已拦截：检出恶意附件".to_owned(),
                    reason.clone(),
                    format!("安全策略拦截（已隔离）：{reason}"),
                    false,
                ),
                Ok(OpenPolicyDecision::SanitizedWorkerOrTextOnly { reason }) => (
                    BadgeTone::Warning,
                    "Browser Launch Blocked (HTML/SVG)".to_owned(),
                    "禁止浏览器直接打开（HTML/SVG）".to_owned(),
                    reason.clone(),
                    format!("禁止在系统浏览器直接打开，仅允许沙箱/纯文本查看：{reason}"),
                    true,
                ),
                Ok(OpenPolicyDecision::SaveOnlyWithConfirmation { reason }) => (
                    BadgeTone::Danger,
                    "Executable / Script — Save-Only with Confirmation".to_owned(),
                    "可执行文件 / 脚本：禁止直接打开".to_owned(),
                    reason.clone(),
                    format!("高危可执行文件或脚本不可直接打开，仅限确认后另存：{reason}"),
                    true,
                ),
                Ok(OpenPolicyDecision::Allowed { caution }) => match caution {
                    Some(msg) if scan_state != ScanState::EngineVerifiedNoDetection => (
                        BadgeTone::Warning,
                        "Caution: Not Engine-Verified Yet".to_owned(),
                        "提醒：尚未通过杀毒引擎验证".to_owned(),
                        format!(
                            "{msg}. Run Scan before saving or opening this attachment."
                        ),
                        format!(
                            "当前状态为「{}」（未经本地杀毒引擎验证），建议先点击「立即扫描」后再导出或打开。",
                            mail_core::presentation::scan_state_label(
                                mail_core::domain::UiLanguage::ZhCn,
                                scan_state
                            )
                        ),
                        true,
                    ),
                    Some(msg) => (
                        BadgeTone::Warning,
                        "Allowed with Caution".to_owned(),
                        "允许（含安全提示）".to_owned(),
                        msg.clone(),
                        msg,
                        true,
                    ),
                    None => (
                        BadgeTone::Success,
                        "Passed Open Policy Check".to_owned(),
                        "打开校验通过".to_owned(),
                        "Engine-verified clean and passed file-type safety checks. Safe to Save As or preview.".to_owned(),
                        "已通过本地杀毒引擎验证且符合文件类型安全策略，可安全另存导出或预览。".to_owned(),
                        true,
                    ),
                },
                Err(e) => (
                    BadgeTone::Warning,
                    "Policy Check Notice".to_owned(),
                    "打开校验提示".to_owned(),
                    format!("Policy check note: {e}"),
                    format!("打开校验未能完成：{e}"),
                    false,
                ),
            }
        };

        let cur_lang = self.settings.language;
        self.status_note = if cur_lang.is_zh() {
            format!("{decision_title_zh}：{decision_detail_zh}")
        } else {
            format!("{decision_title_en}: {decision_detail_en}")
        };

        self.open_check_modal = Some(AttachmentOpenCheckModalState {
            attachment_id: attachment_id.to_owned(),
            message_id: message_id.to_owned(),
            part_id: part_id.to_owned(),
            filename,
            mime_type,
            size_bytes,
            scan_engine,
            scan_state,
            scan_detail,
            is_scanning,
            decision_tone,
            decision_title_en,
            decision_title_zh,
            decision_detail_en,
            decision_detail_zh,
            can_save,
            can_scan: !is_scanning && scan_state != ScanState::Infected,
        });
        cx.notify();
    }

    pub(crate) fn save_attachment_via_dialog(
        &mut self,
        message_id: &str,
        part_id: &str,
        cx: &mut Context<Self>,
    ) {
        let attachment_id = format!("{message_id}-{part_id}");
        let is_scanning = self.scanning_attachments.contains(&attachment_id);
        match self.vault.load_attachment_bytes_for_save(message_id, part_id) {
            Ok((filename, bytes, scan_state)) => {
                let clean_name = sanitize_suggested_filename(&filename);
                if !is_scanning && scan_state == ScanState::EngineVerifiedNoDetection {
                    self.prompt_save_bytes(clean_name, bytes, "attachment", cx);
                } else {
                    self.pending_save_confirm = Some(PendingSaveConfirmation {
                        attachment_id,
                        message_id: message_id.to_owned(),
                        part_id: part_id.to_owned(),
                        filename: clean_name,
                        bytes,
                        scan_state,
                        is_scanning,
                        action_kind: PendingAttachmentActionKind::SaveAs,
                    });
                    cx.notify();
                }
            }
            Err(err) => {
                self.status_note = err;
                cx.notify();
            }
        }
    }

    pub(crate) fn prompt_save_bytes(
        &mut self,
        suggested_name: String,
        bytes: Vec<u8>,
        kind_label: &'static str,
        cx: &mut Context<Self>,
    ) {
        let dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
        let rx = cx.prompt_for_new_path(&dir, Some(&suggested_name));
        cx.spawn(async move |this, cx| {
            let path = match rx.await {
                Ok(Ok(Some(p))) => p,
                Ok(Ok(None)) => return,
                Ok(Err(err)) => {
                    let _ = this.update(cx, |shell, cx| {
                        shell.status_note = format!("Save dialog unavailable: {err}");
                        cx.notify();
                    });
                    return;
                }
                Err(_) => return,
            };
            let display_path = path.display().to_string();
            let res = cx
                .background_executor()
                .spawn(async move { std::fs::write(&path, &bytes) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                match res {
                    Ok(()) => {
                        shell.status_note = format!("Saved {kind_label} to {display_path}");
                    }
                    Err(err) => {
                        shell.status_note = format!("Failed to save {kind_label}: {err}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn export_selected_eml_via_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let raw_bytes = match self
            .vault
            .load_raw_eml(&msg.account_id, msg.raw_blob_uuid.as_deref())
        {
            Ok(b) => b,
            Err(err) => {
                self.status_note = format!(".eml export unavailable: {err}");
                cx.notify();
                return;
            }
        };
        let mut slug = sanitize_suggested_filename(&msg.subject);
        if !slug.to_ascii_lowercase().ends_with(".eml") {
            slug.push_str(".eml");
        }
        self.prompt_save_bytes(slug, raw_bytes, ".eml message", cx);
    }

    pub(crate) fn export_quarantine_via_dialog(
        &mut self,
        att_id: String,
        cx: &mut Context<Self>,
    ) {
        let unlocked = self.security_center.forensic_mode_unlocked;
        if !unlocked {
            self.status_note =
                "Unlock Forensic Mode before exporting quarantined samples.".to_owned();
            self.security_center.pending_forensic_confirm_id = None;
            cx.notify();
            return;
        }
        let vault = self.vault.clone();
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select directory for read-only .quarantined forensic export".into()),
        });
        cx.spawn(async move |this, cx| {
            let dir = match rx.await {
                Ok(Ok(Some(mut dirs))) if !dirs.is_empty() => dirs.remove(0),
                Ok(Ok(_)) => {
                    let _ = this.update(cx, |shell, cx| {
                        shell.security_center.pending_forensic_confirm_id = None;
                        cx.notify();
                    });
                    return;
                }
                Ok(Err(_)) | Err(_) => std::env::current_dir()
                    .unwrap_or_else(|_| std::env::temp_dir())
                    .join(".cache/tmail-quarantine-export"),
            };
            let res = cx
                .background_executor()
                .spawn(async move {
                    vault.export_quarantined_forensic(&att_id, &dir, unlocked, true)
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                match res {
                    Ok(rec) => {
                        shell.status_note = format!(
                            "Forensic export (read-only) saved: {}",
                            rec.exported_path.display()
                        );
                    }
                    Err(e) => {
                        shell.status_note = format!("Forensic export blocked: {e}");
                    }
                }
                shell.security_center.pending_forensic_confirm_id = None;
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn export_compliance_audit_via_dialog(&mut self, cx: &mut Context<Self>) {
        let vault = self.vault.clone();
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select directory for zero-leak Compliance Audit JSON".into()),
        });
        cx.spawn(async move |this, cx| {
            let dir = match rx.await {
                Ok(Ok(Some(mut dirs))) if !dirs.is_empty() => dirs.remove(0),
                Ok(Ok(_)) => return,
                Ok(Err(_)) | Err(_) => std::env::current_dir()
                    .unwrap_or_else(|_| std::env::temp_dir())
                    .join(".cache/tmail-compliance-audit"),
            };
            let res = cx
                .background_executor()
                .spawn(async move { vault.export_compliance_audit_json(&dir) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                match res {
                    Ok(path) => {
                        shell.status_note = format!(
                            "Compliance audit JSON exported (zero-leak): {}",
                            path.display()
                        );
                    }
                    Err(err) => {
                        shell.status_note = format!("Compliance audit export failed: {err}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn open_raw_source_modal(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        match self
            .vault
            .load_raw_eml(&msg.account_id, msg.raw_blob_uuid.as_deref())
        {
            Ok(bytes) => {
                let (txt, trunc) = format_raw_eml_preview(&bytes, MAX_RAW_EML_PREVIEW_BYTES);
                self.raw_source_modal = Some((msg.subject, txt, trunc));
            }
            Err(err) => {
                self.status_note = format!("Raw EML unavailable: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn send_active_composer(&mut self, cx: &mut Context<Self>) {
        let Some(comp) = self.composer.clone() else {
            return;
        };
        let to = comp.parsed_to();
        let cc = comp.parsed_cc();
        let bcc = comp.parsed_bcc();
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            if let Some(c) = self.composer.as_mut() {
                c.error_note =
                    Some("Enter at least one valid To/Cc/Bcc email address before sending.".to_owned());
            }
            cx.notify();
            return;
        }
        let policy = AnonymousOutboundPolicy {
            utc_date: self.settings.utc_date_enabled,
            strip_x_mailer: self.settings.strip_x_mailer,
            strip_image_exif: self.settings.strip_exif_default,
        };
        let undo_secs = u64::from(self.settings.undo_send_delay_secs);
        match self.vault.send_composed_email(
            comp.draft_id.as_deref(),
            &comp.account_id,
            &comp.from_email,
            &to,
            &cc,
            &bcc,
            if comp.subject.trim().is_empty() {
                "(no subject)"
            } else {
                &comp.subject
            },
            comp.body_mode,
            &comp.body_text,
            comp.in_reply_to.as_deref(),
            comp.references.as_deref(),
            &comp.attachments,
            comp.confirm_risky_attachments,
            policy,
            undo_secs,
            comp.protection_mode,
        ) {
            Ok(rec) => {
                let subj = if comp.subject.trim().is_empty() {
                    "(no subject)".to_owned()
                } else {
                    comp.subject.clone()
                };
                self.composer = None;
                self.active_tab = ActiveTab::Inbox;
                self.schedule_outbound_dispatch(rec, subj, undo_secs, cx);
                return;
            }
            Err(err) => {
                if let Some(c) = self.composer.as_mut() {
                    c.error_note = Some(err);
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn schedule_outbound_dispatch(
        &mut self,
        rec: mail_core::domain::OutboundQueueRecord,
        subj: String,
        undo_secs: u64,
        cx: &mut Context<Self>,
    ) {
        let id_for_timer = rec.id.clone();
        self.pending_undo_outbound = Some((rec.id.clone(), subj));
        self.status_note = format!("Queued outbound {} ({undo_secs}s undo window)", rec.id);
        self.saved_drafts = self.vault.list_drafts(None).unwrap_or_default();
        self.refresh_outbound_ledger();
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            if undo_secs > 0 {
                cx.background_executor()
                    .timer(Duration::from_secs(undo_secs))
                    .await;
            }
            let send_res = cx
                .background_executor()
                .spawn({
                    let v = vault.clone();
                    async move { v.process_due_outbound_detailed() }
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                if shell
                    .pending_undo_outbound
                    .as_ref()
                    .is_some_and(|(id, _)| id == &id_for_timer)
                {
                    shell.pending_undo_outbound = None;
                }
                match send_res {
                    Ok(rep) if rep.failed > 0 => {
                        shell.status_note = format!(
                            "Outbound error: {} failed (open Ledger to retry)",
                            rep.failed
                        );
                    }
                    Ok(rep) if rep.completed > 0 => {
                        shell.status_note = format!(
                            "Sent {} email(s) cleanly (SMTP + Sent archived)",
                            rep.completed
                        );
                    }
                    Ok(rep) if rep.smtp_sent > 0 => {
                        shell.status_note =
                            "SMTP sent; IMAP Sent APPEND pending retry".to_owned();
                    }
                    Ok(_) => {}
                    Err(err) => {
                        shell.status_note = format!("Outbound SMTP error: {err}");
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn batch_set_read(&mut self, unread: bool, cx: &mut Context<Self>) {
        if self.selected_msg_ids.is_empty() {
            return;
        }
        let ids: Vec<(String, String)> = self
            .messages
            .iter()
            .filter(|m| self.selected_msg_ids.contains(&m.id))
            .map(|m| (m.account_id.clone(), m.id.clone()))
            .collect();
        let count = ids.len();
        for (aid, mid) in ids {
            let _ = self.vault.set_message_read_state(&aid, &mid, unread);
        }
        self.status_note = format!(
            "Marked {count} message(s) as {}",
            if unread { "unread" } else { "read" }
        );
        self.reload_messages_from_vault(cx);
        cx.notify();
    }

    pub(crate) fn batch_toggle_star(&mut self, cx: &mut Context<Self>) {
        if self.selected_msg_ids.is_empty() {
            return;
        }
        let items: Vec<(String, String, bool)> = self
            .messages
            .iter()
            .filter(|m| self.selected_msg_ids.contains(&m.id))
            .map(|m| (m.account_id.clone(), m.id.clone(), !m.starred))
            .collect();
        let count = items.len();
        for (aid, mid, starred) in items {
            let _ = self.vault.queue_local_flag_mutation(
                &aid,
                &mid,
                PendingActionKind::SetStarred,
                starred,
            );
        }
        self.status_note = format!("Updated star on {count} message(s)");
        self.reload_messages_from_vault(cx);
        cx.notify();
    }

    pub(crate) fn batch_move_folder(
        &mut self,
        target_folder_id: &'static str,
        label: &'static str,
        cx: &mut Context<Self>,
    ) {
        if self.selected_msg_ids.is_empty() {
            return;
        }
        let items: Vec<(String, String)> = self
            .messages
            .iter()
            .filter(|m| self.selected_msg_ids.contains(&m.id))
            .map(|m| (m.account_id.clone(), m.id.clone()))
            .collect();
        let mut moved = 0usize;
        for (aid, mid) in items {
            if self
                .vault
                .move_message_folder(&aid, &mid, target_folder_id)
                .is_ok()
            {
                moved += 1;
            }
        }
        self.selected_msg_ids.clear();
        self.selection_anchor_id = None;
        self.status_note = format!("{label} {moved} selected message(s)");
        self.reload_messages_from_vault(cx);
        cx.notify();
    }

    pub(crate) fn cycle_focus_region(&mut self, forward: bool, cx: &mut Context<Self>) {
        let mut regions = Vec::with_capacity(3);
        if self.show_sidebar {
            regions.push(FocusRegion::Sidebar);
        }
        regions.push(FocusRegion::MessageList);
        if self.settings.reading_pane_layout != ReadingPaneLayout::Off {
            regions.push(FocusRegion::ReaderPane);
        }
        if regions.is_empty() {
            return;
        }
        let cur = regions
            .iter()
            .position(|&r| r == self.focus_region)
            .unwrap_or(0);
        let next = if forward {
            (cur + 1) % regions.len()
        } else {
            (cur + regions.len() - 1) % regions.len()
        };
        self.focus_region = regions[next];
        self.keyboard_focus_visible = true;
        self.status_note = format!("Focused region: {:?}", self.focus_region);
        cx.notify();
    }

    pub(crate) fn report_selected_as_spam(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let body_text = self.current_stage1_plain_or_preview(&msg);
        match self.vault.train_message_spam_feedback(&msg, &body_text, true) {
            Ok(stats) => {
                self.spam_stats = stats;
                self.status_note = format!(
                    "Reported `{}` as spam & moved to Spam (trained {} spam docs)",
                    msg.subject, stats.total_spam_docs
                );
                self.reload_messages_from_vault(cx);
            }
            Err(err) => {
                self.status_note = format!("Report spam failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn handle_folder_drop(
        &mut self,
        drag: &DraggedMessages,
        folder: &mail_core::domain::FolderRecord,
        cx: &mut Context<Self>,
    ) {
        if let Err(reason) = can_drop_messages_to_folder(&drag.account_ids, folder) {
            self.status_note = reason.to_owned();
            cx.notify();
            return;
        }
        let target_folder = folder.id.clone();
        let target_label = folder.label.clone();
        if drag.message_ids.len() == 1 {
            let mid = &drag.message_ids[0];
            if let Some(msg) = self.messages.iter().find(|m| &m.id == mid).cloned() {
                if let Ok(Some(prev_folder)) =
                    self.vault
                        .move_message_folder(&msg.account_id, &msg.id, &target_folder)
                {
                    self.action_toast_gen = self.action_toast_gen.saturating_add(1);
                    let gen = self.action_toast_gen;
                    self.undo_action_toast = Some((
                        msg.id.clone(),
                        prev_folder,
                        format!("Moved to {target_label}: {}", msg.subject),
                        gen,
                    ));
                    self.status_note = format!("Moved `{}` to {target_label} (8s Undo)", msg.subject);
                    cx.spawn(async move |this, cx| {
                        cx.background_executor().timer(Duration::from_secs(8)).await;
                        let _ = this.update(cx, |shell, cx| {
                            if shell
                                .undo_action_toast
                                .as_ref()
                                .is_some_and(|(_, _, _, g)| *g == gen)
                            {
                                shell.undo_action_toast = None;
                                cx.notify();
                            }
                        });
                    })
                    .detach();
                }
            }
        } else {
            let mut moved = 0usize;
            for mid in &drag.message_ids {
                if let Some(aid) = self
                    .messages
                    .iter()
                    .find(|m| &m.id == mid)
                    .map(|m| m.account_id.clone())
                {
                    if self
                        .vault
                        .move_message_folder(&aid, mid, &target_folder)
                        .is_ok()
                    {
                        moved += 1;
                    }
                }
            }
            self.selected_msg_ids.clear();
            self.selection_anchor_id = None;
            self.status_note = format!("Moved {moved} message(s) to {target_label}");
        }
        self.reload_messages_from_vault(cx);
        cx.notify();
    }

    pub(crate) fn copy_selected_reader_text(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(range) = self.selected_text_box_range else {
            return false;
        };
        let show_html_tiles = !self.prefer_plain_text
            && self.latest_render.as_ref().is_some_and(|r| {
                r.stage2.stage == mail_core::RenderStage::SanitizedHtmlTiles && !r.tiles.is_empty()
            });
        let txt = if show_html_tiles {
            let Some(res) = self.latest_render.as_ref() else {
                return false;
            };
            extract_selected_text_boxes_text(&res.stage2.text_boxes, Some(range))
        } else {
            let body_text = self
                .latest_render
                .as_ref()
                .map(|r| r.stage1.plain_text.clone())
                .filter(|t| !t.is_empty())
                .or_else(|| self.current_message().map(|m| m.preview.clone()))
                .unwrap_or_default();
            let (lo, hi) = (range.0.min(range.1), range.0.max(range.1));
            super::reader_pane::split_plain_text_lines_bounded(&body_text, 4000)
                .into_iter()
                .enumerate()
                .filter(|(idx, _)| *idx >= lo && *idx <= hi)
                .map(|(_, l)| l)
                .collect::<Vec<_>>()
                .join("\n")
        };
        if txt.is_empty() {
            return false;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(txt));
        self.status_note = mail_core::presentation::tr(
            self.settings.language,
            "Copied selected text to clipboard",
            "已复制选中文本到剪贴板",
        )
        .to_owned();
        cx.notify();
        true
    }

    pub(crate) fn trigger_move_with_undo(
        &mut self,
        target_folder_id: &'static str,
        label: &'static str,
        cx: &mut Context<Self>,
    ) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        match self
            .vault
            .move_message_folder(&msg.account_id, &msg.id, target_folder_id)
        {
            Ok(Some(prev_folder)) => {
                self.action_toast_gen = self.action_toast_gen.saturating_add(1);
                let gen = self.action_toast_gen;
                self.undo_action_toast = Some((
                    msg.id.clone(),
                    prev_folder,
                    format!("{label}: {}", msg.subject),
                    gen,
                ));
                self.status_note = format!("{label} message `{}` (8s Undo)", msg.subject);
                self.reload_messages_from_vault(cx);
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(Duration::from_secs(8)).await;
                    let _ = this.update(cx, |shell, cx| {
                        if shell
                            .undo_action_toast
                            .as_ref()
                            .is_some_and(|(_, _, _, g)| *g == gen)
                        {
                            shell.undo_action_toast = None;
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
            Ok(None) => {}
            Err(err) => {
                self.status_note = format!("{label} failed: {err}");
            }
        }
        cx.notify();
    }

    pub(crate) fn toggle_selected_read(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let _ = self
            .vault
            .set_message_read_state(&msg.account_id, &msg.id, !msg.unread);
        self.reload_messages_from_vault(cx);
        cx.notify();
    }

    pub(crate) fn toggle_selected_star(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let _ = self.vault.queue_local_flag_mutation(
            &msg.account_id,
            &msg.id,
            PendingActionKind::SetStarred,
            !msg.starred,
        );
        self.reload_messages_from_vault(cx);
        cx.notify();
    }

    pub(crate) fn run_precache_batch_now(&mut self, limit: usize, cx: &mut Context<Self>) {
        let vault = self.vault.clone();
        let supervisor = Arc::clone(&self.supervisor);
        self.precache_note = Some(format!(
            "Running bounded worker precache (max {limit} messages)..."
        ));
        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move { run_bounded_worker_precache(&vault, &supervisor, limit) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.precache_note = Some(outcome);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn open_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.command_palette.open = true;
        self.command_palette.query.clear();
        self.command_palette.selected_idx = 0;
        self.cmd_palette_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.cmd_palette_input
            .read(cx)
            .focus_handle(cx)
            .focus(window, cx);
        cx.notify();
    }

    pub(crate) fn toggle_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.command_palette.open {
            self.command_palette.open = false;
            self.command_palette.query.clear();
            self.focus_handle.focus(window, cx);
            cx.notify();
        } else {
            self.open_command_palette(window, cx);
        }
    }

    pub(crate) fn focus_list_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.active_tab = ActiveTab::Inbox;
        self.find_in_page_open = false;
        self.search_input
            .read(cx)
            .focus_handle(cx)
            .focus(window, cx);
        cx.notify();
    }

    pub(crate) fn toggle_find_in_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.active_tab = ActiveTab::Inbox;
        if self.find_in_page_open {
            self.close_find_in_page(window, cx);
        } else {
            self.find_in_page_open = true;
            self.find_input.read(cx).focus_handle(cx).focus(window, cx);
            cx.notify();
        }
    }

    pub(crate) fn close_find_in_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.find_in_page_open = false;
        self.find_in_page_query.clear();
        self.find_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    pub(crate) fn execute_palette_command(
        &mut self,
        kind: PaletteCommandKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.command_palette.open = false;
        self.command_palette.query.clear();
        self.command_palette.selected_idx = 0;
        self.focus_handle.focus(window, cx);
        self.execute_palette_command_no_win(kind, cx);
        if self.active_tab == ActiveTab::Composer {
            self.sync_composer_inputs_and_focus(false, window, cx);
        }
    }

    pub(crate) fn execute_palette_command_no_win(
        &mut self,
        kind: PaletteCommandKind,
        cx: &mut Context<Self>,
    ) {
        self.command_palette.open = false;
        self.command_palette.query.clear();
        self.command_palette.selected_idx = 0;
        match kind {
            PaletteCommandKind::NewEmail => self.open_new_composer_no_win(cx),
            PaletteCommandKind::Reply => self.open_reply_composer_no_win(false, cx),
            PaletteCommandKind::ReplyAll => self.open_reply_composer_no_win(true, cx),
            PaletteCommandKind::Forward => self.open_forward_composer_no_win(cx),
            PaletteCommandKind::Archive => self.trigger_move_with_undo("archive", "Archived", cx),
            PaletteCommandKind::Delete => self.trigger_move_with_undo("trash", "Deleted", cx),
            PaletteCommandKind::TogglePlainHtml => {
                self.prefer_plain_text = !self.prefer_plain_text;
                cx.notify();
            }
            PaletteCommandKind::ToggleTheme => {
                self.toggle_explicit_theme(None, cx);
            }
            PaletteCommandKind::ExportEml => self.export_selected_eml_via_dialog(cx),
            PaletteCommandKind::OpenSecurityCenter => {
                self.refresh_outbound_ledger();
                self.active_tab = ActiveTab::SecurityCenter;
                cx.notify();
            }
            PaletteCommandKind::OpenSettings => {
                self.open_settings_tab(cx);
            }
            PaletteCommandKind::SwitchCalendar => {
                self.switch_to_pim_tab(ActiveTab::Calendar, cx);
            }
            PaletteCommandKind::SwitchTasks => {
                self.switch_to_pim_tab(ActiveTab::Tasks, cx);
            }
            PaletteCommandKind::SwitchContacts => {
                self.switch_to_pim_tab(ActiveTab::Contacts, cx);
            }
            PaletteCommandKind::OpenGallery => {
                self.active_tab = ActiveTab::Gallery;
                cx.notify();
            }
            PaletteCommandKind::OpenAbout => {
                self.show_about_modal = true;
                cx.notify();
            }
            PaletteCommandKind::CreateTaskFromMessage => {
                self.create_task_from_current_message(cx);
            }
            PaletteCommandKind::CreateEventFromMessage => {
                self.create_event_from_current_message(cx);
            }
            PaletteCommandKind::AddContactFromMessage => {
                self.save_sender_from_current_message(cx);
            }
            PaletteCommandKind::ReclaimMemory => {
                let ok = self.vault.reclaim_idle_memory_now().unwrap_or(false);
                self.status_note = format!("Idle memory reclaim completed (os_reclaim={ok})");
                cx.notify();
            }
            PaletteCommandKind::LockVault => {
                self.request_lock_vault(cx);
            }
            PaletteCommandKind::SwitchFolder(folder_id) => {
                self.active_folder_id = folder_id;
                self.server_matched_uids = None;
                self.active_tab = ActiveTab::Inbox;
                self.reload_messages_from_vault(cx);
                cx.notify();
            }
            PaletteCommandKind::SwitchAccount(acct) => {
                self.select_account_scope(acct, cx);
            }
            PaletteCommandKind::SelectMessage(msg_id) => {
                self.selected_msg_id = msg_id.clone();
                self.small_pane_mode = SmallViewportMode::Reader;
                self.active_tab = ActiveTab::Inbox;
                if let Some(msg) = self.messages.iter().find(|m| m.id == msg_id).cloned() {
                    self.reset_reader_interaction_state(msg_id, &msg, cx);
                } else {
                    self.active_attachments =
                        load_attachment_metas(&self.vault, &self.selected_msg_id);
                    self.dispatch_selected_render(cx);
                    cx.notify();
                }
            }
        }
    }

    pub(crate) fn capture_key_down(
        &mut self,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = ev.keystroke.key.as_str();
        let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
        let shift = ev.keystroke.modifiers.shift;

        if ctrl && !shift && key == "k" {
            self.toggle_command_palette(window, cx);
            cx.stop_propagation();
            return;
        }

        if self.command_palette.open {
            let items = build_filtered_palette_items(
                &self.command_palette.query,
                self.settings.shortcut_scheme,
                self.settings.language,
                &self.folders,
                &self.accounts,
                &self.messages,
            );
            match key {
                "escape" => {
                    self.command_palette.open = false;
                    self.command_palette.query.clear();
                    self.focus_handle.focus(window, cx);
                    cx.notify();
                    cx.stop_propagation();
                }
                "up" => {
                    self.command_palette.selected_idx =
                        self.command_palette.selected_idx.saturating_sub(1);
                    cx.notify();
                    cx.stop_propagation();
                }
                "down" => {
                    if !items.is_empty() {
                        self.command_palette.selected_idx =
                            (self.command_palette.selected_idx + 1).min(items.len() - 1);
                    }
                    cx.notify();
                    cx.stop_propagation();
                }
                "enter" => {
                    if let Some(item) = items.get(self.command_palette.selected_idx).cloned() {
                        self.execute_palette_command(item.kind, window, cx);
                    } else {
                        self.command_palette.open = false;
                        self.focus_handle.focus(window, cx);
                        cx.notify();
                    }
                    cx.stop_propagation();
                }
                _ => {}
            }
            return;
        }

        if self.active_tab == ActiveTab::Composer && self.composer.is_some() {
            if ctrl && !shift && key == "enter" {
                self.send_active_composer(cx);
                cx.stop_propagation();
                return;
            }
            if ctrl && !shift && key == "s" {
                self.save_current_draft_now(cx);
                cx.stop_propagation();
                return;
            }
            if key == "escape" && !ctrl {
                self.save_current_draft_now(cx);
                self.active_tab = ActiveTab::Inbox;
                self.focus_handle.focus(window, cx);
                cx.notify();
                cx.stop_propagation();
                return;
            }
        }

        if key == "escape" && !ctrl {
            if self.show_about_modal {
                self.show_about_modal = false;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.pim.cal_picker_open {
                self.pim.cal_picker_open = false;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.raw_source_modal.is_some() {
                self.raw_source_modal = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.show_account_switcher
                || self.show_move_popover
                || self.show_ledger_popover
                || self.show_whitelist_popover
                || self.show_remote_urls_popover
                || self.wizard.open
                || self.confirm_link_target.is_some()
            {
                self.show_account_switcher = false;
                self.show_move_popover = false;
                self.show_ledger_popover = false;
                self.show_whitelist_popover = false;
                self.show_remote_urls_popover = false;
                self.wizard.open = false;
                self.confirm_link_target = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.pending_save_confirm.is_some() {
                self.pending_save_confirm = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.open_check_modal.is_some() {
                self.open_check_modal = None;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.v29.snapshots_modal_open {
                self.v29.snapshots_modal_open = false;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.v29.reset_settings_confirm_open {
                self.v29.reset_settings_confirm_open = false;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.v29.factory_reset_modal_open {
                self.v29.factory_reset_modal_open = false;
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.find_input.read(cx).focus_handle(cx).is_focused(window) || self.find_in_page_open {
                self.close_find_in_page(window, cx);
                cx.stop_propagation();
                return;
            }
            if !self.selected_msg_ids.is_empty() {
                self.clear_multi_selection(cx);
                cx.stop_propagation();
                return;
            }
            if self.search_input.read(cx).focus_handle(cx).is_focused(window) {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.search_input.update(cx, |s, cx| s.set_value("", window, cx));
                    self.server_matched_uids = None;
                    self.reload_messages_from_vault(cx);
                }
                self.focus_handle.focus(window, cx);
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if self.update_url_input.read(cx).focus_handle(cx).is_focused(window)
                || self.folder_filter_input.read(cx).focus_handle(cx).is_focused(window)
                || self.wizard_inputs.email.read(cx).focus_handle(cx).is_focused(window)
                || self.wizard_inputs.secret.read(cx).focus_handle(cx).is_focused(window)
                || self.wizard_inputs.jmap_url.read(cx).focus_handle(cx).is_focused(window)
            {
                self.focus_handle.focus(window, cx);
                cx.notify();
                cx.stop_propagation();
            }
        }

        if key == "enter" && self.find_input.read(cx).focus_handle(cx).is_focused(window) {
            let match_total = self
                .latest_render
                .as_ref()
                .map(|r| {
                    let q = self.find_in_page_query.trim().to_ascii_lowercase();
                    if q.is_empty() {
                        0
                    } else {
                        r.stage2
                            .text_boxes
                            .iter()
                            .filter(|b| b.text.to_ascii_lowercase().contains(&q))
                            .count()
                    }
                })
                .unwrap_or(0);
            if match_total > 0 {
                if shift {
                    self.find_match_idx = if self.find_match_idx == 0 {
                        match_total - 1
                    } else {
                        self.find_match_idx - 1
                    };
                } else {
                    self.find_match_idx = (self.find_match_idx + 1) % match_total;
                }
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if ctrl
            && !shift
            && key == "c"
            && window.focused_input(cx).is_none()
            && self.copy_selected_reader_text(cx)
        {
            cx.stop_propagation();
            return;
        }

        if key == "f6" {
            self.cycle_focus_region(!shift, cx);
            cx.stop_propagation();
        }
    }

    pub(crate) fn handle_key_down(
        &mut self,
        ev: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Isolate global / Gmail single-key shortcuts whenever any native Input/Textarea has focus.
        if window.focused_input(cx).is_some() {
            return;
        }
        let key = ev.keystroke.key.as_str();
        let ctrl = ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform;
        let shift = ev.keystroke.modifiers.shift;

        if let Some(action) =
            resolve_shortcut_action(self.settings.shortcut_scheme, ctrl, shift, key)
        {
            self.dispatch_action_id(action, window, cx);
        }
    }

    pub(crate) fn dispatch_action_id(
        &mut self,
        action: ActionId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match action {
            ActionId::CommandPalette => self.toggle_command_palette(window, cx),
            ActionId::SwitchMailbox => {
                self.active_tab = ActiveTab::Inbox;
                self.schedule_idle_reclaim(cx);
                cx.notify();
            }
            ActionId::SwitchCalendar => self.switch_to_pim_tab(ActiveTab::Calendar, cx),
            ActionId::SwitchTasks => self.switch_to_pim_tab(ActiveTab::Tasks, cx),
            ActionId::SwitchContacts => self.switch_to_pim_tab(ActiveTab::Contacts, cx),
            ActionId::NewEmail => self.open_new_composer(window, cx),
            ActionId::Reply => self.open_reply_composer(false, window, cx),
            ActionId::ReplyAll => self.open_reply_composer(true, window, cx),
            ActionId::Forward => self.open_forward_composer(window, cx),
            ActionId::Archive => self.trigger_move_with_undo("archive", "Archived", cx),
            ActionId::Delete => {
                let in_purge = self.active_folder_id.eq_ignore_ascii_case("trash")
                    || self.active_folder_id.eq_ignore_ascii_case("spam")
                    || self
                        .folders
                        .iter()
                        .find(|f| f.id == self.active_folder_id)
                        .is_some_and(|f| {
                            matches!(
                                f.kind,
                                mail_core::presentation::FolderKind::Trash
                                    | mail_core::presentation::FolderKind::Spam
                            )
                        });
                if in_purge && !self.selected_msg_id.is_empty() {
                    self.pending_perm_delete_ids = Some(vec![self.selected_msg_id.clone()]);
                    cx.notify();
                } else {
                    self.trigger_move_with_undo("trash", "Deleted", cx);
                }
            }
            ActionId::ToggleStar => self.toggle_selected_star(cx),
            ActionId::ToggleRead => self.toggle_selected_read(cx),
            ActionId::NextMessage => {
                self.keyboard_focus_visible = true;
                self.focus_region = FocusRegion::MessageList;
                self.step_selection(1, cx);
            }
            ActionId::PrevMessage => {
                self.keyboard_focus_visible = true;
                self.focus_region = FocusRegion::MessageList;
                self.step_selection(-1, cx);
            }
            ActionId::SearchList => self.focus_list_search(window, cx),
            ActionId::SearchGlobal => self.toggle_find_in_page(window, cx),
            ActionId::TogglePlainHtml => {
                self.prefer_plain_text = !self.prefer_plain_text;
                cx.notify();
            }
            ActionId::ToggleSidebar => {
                self.show_sidebar = !self.show_sidebar;
                self.schedule_idle_reclaim(cx);
                cx.notify();
            }
            ActionId::ToggleReadingPane => self.cycle_reading_pane_layout(cx),
            ActionId::ZoomIn => {
                self.zoom_milli = (self.zoom_milli + 100).min(1500);
                self.schedule_debounced_render(cx);
                cx.notify();
            }
            ActionId::ZoomOut => {
                self.zoom_milli = self.zoom_milli.saturating_sub(100).max(700);
                self.schedule_debounced_render(cx);
                cx.notify();
            }
            ActionId::ZoomReset => {
                self.zoom_milli = 1000;
                self.schedule_debounced_render(cx);
                cx.notify();
            }
            ActionId::UiZoomIn => {
                let next = step_ui_zoom_percent(self.settings.ui_zoom_percent, 1);
                self.set_ui_zoom(next, Some(window), cx);
            }
            ActionId::UiZoomOut => {
                let next = step_ui_zoom_percent(self.settings.ui_zoom_percent, -1);
                self.set_ui_zoom(next, Some(window), cx);
            }
            ActionId::UiZoomReset => {
                self.set_ui_zoom(100, Some(window), cx);
            }
            ActionId::FocusNextRegion => {
                self.focus_handle.focus(window, cx);
                self.cycle_focus_region(true, cx);
            }
            ActionId::FocusPrevRegion => {
                self.focus_handle.focus(window, cx);
                self.cycle_focus_region(false, cx);
            }
            ActionId::OpenInNewTab => {
                if let Some(msg) = self.current_message().cloned() {
                    self.open_message_in_tab(&msg.id, &msg.subject, cx);
                }
            }
        }
    }

    pub(crate) fn schedule_debounced_render(&mut self, cx: &mut Context<Self>) {
        self.resize_debounce_gen = self.resize_debounce_gen.saturating_add(1);
        let gen = self.resize_debounce_gen;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(150))
                .await;
            let _ = this.update(cx, |shell, cx| {
                if shell.resize_debounce_gen == gen {
                    shell.dispatch_selected_render(cx);
                }
            });
        })
        .detach();
    }

    fn compute_remote_images_fingerprint(map: &std::collections::HashMap<String, String>) -> u64 {
        if map.is_empty() {
            return 0;
        }
        use std::hash::{Hash as _, Hasher as _};
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort_unstable();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for k in keys {
            k.hash(&mut h);
            map[k].len().hash(&mut h);
        }
        h.finish()
    }

    pub(crate) fn load_remote_images_via_proxy(
        &mut self,
        urls: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        if urls.is_empty() {
            return;
        }
        if self.vault.enterprise_policy().lock_remote_content_blocked {
            self.status_note =
                "Blocked by Enterprise Policy (lock_remote_content_blocked = true).".to_owned();
            cx.notify();
            return;
        }
        let vault = self.vault.clone();
        let msg_id_check = self.selected_msg_id.clone();
        let msg_id_for_cache = msg_id_check.clone();
        let account_id_for_cache = self
            .current_message()
            .map(|m| m.account_id.clone())
            .unwrap_or_default();
        let should_cache = self.settings.cache_loaded_remote_images;
        let max_mib = self.settings.remote_image_cache_max_mib;
        cx.spawn(async move |this, cx| {
            let fetched = cx
                .background_executor()
                .spawn(async move {
                    let res = vault.fetch_remote_images(&urls);
                    if should_cache && !account_id_for_cache.is_empty() {
                        if let Ok(ref sum) = res {
                            if !sum.resolved_data_uris.is_empty() {
                                let _ = vault.save_cached_remote_images(
                                    &account_id_for_cache,
                                    &msg_id_for_cache,
                                    &sum.resolved_data_uris,
                                    max_mib,
                                );
                            }
                        }
                    }
                    res
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                if shell.selected_msg_id != msg_id_check {
                    return;
                }
                match fetched {
                    Ok(summary) => {
                        let loaded = summary.resolved_data_uris.len();
                        let failed = summary.failed_reasons.len();
                        for (k, v) in summary.resolved_data_uris {
                            shell.cached_remote_image_urls.remove(&k);
                            shell.resolved_remote_images.insert(k, v);
                        }
                        shell.remote_failed_reasons = summary.failed_reasons;
                        shell.allow_remote_for_current = !shell.resolved_remote_images.is_empty();
                        if should_cache && loaded > 0 {
                            shell.v29.data_overview = shell.vault.data_dir_overview();
                        }
                        shell.status_note = if shell.settings.language.is_zh() {
                            if failed > 0 {
                                format!(
                                    "隐私代理：已加载 {loaded} 张，失败 {failed} 张（详情见远图列表）"
                                )
                            } else {
                                format!("隐私代理：已安全加载 {loaded} 张远程图片")
                            }
                        } else if failed > 0 {
                            format!(
                                "Privacy Proxy: {loaded} loaded, {failed} failed (see URL list)"
                            )
                        } else {
                            format!("Privacy Proxy: {loaded} remote image(s) loaded")
                        };
                    }
                    Err(err) => {
                        shell.status_note = format!("Privacy Proxy error: {err}");
                    }
                }
                shell.refresh_outbound_ledger();
                shell.dispatch_selected_render(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn dispatch_selected_render(&mut self, cx: &mut Context<Self>) {
        let Some(msg) = self.current_message().cloned() else {
            return;
        };
        let supervisor = Arc::clone(&self.supervisor);
        let vault = self.vault.clone();
        let msg_id_check = msg.id.clone();
        let sender_for_wl = msg.sender_address.clone();
        let allow_remote = self.allow_remote_for_current;
        let resolved_imgs = self.resolved_remote_images.clone();
        let zoom_milli = self.zoom_milli;
        let viewport_w_px = self.last_reader_viewport_w;
        let dark_html_adapt = self.settings.dark_html_adapt;
        let remote_images_fingerprint = Self::compute_remote_images_fingerprint(&resolved_imgs);
        let cache_key = super::RenderCacheKey {
            message_id: msg.id.clone(),
            viewport_width_px: viewport_w_px,
            scale_factor_milli: zoom_milli,
            dark_mode_adapt: dark_html_adapt,
            remote_images_fingerprint,
        };
        let is_cacheable_render = !allow_remote || !resolved_imgs.is_empty();

        // Instant zero-IPC hit when this message was pre-rendered or recently viewed.
        if is_cacheable_render {
            if let Some(cached) = self.render_cache.get_mut(&cache_key) {
                self.render_generation = self.render_generation.saturating_add(1);
                if self.active_attachments.is_empty() && !cached.stage1.attachments.is_empty() {
                    let _ = self
                        .vault
                        .sync_stage1_attachments_to_db(&msg_id_check, &cached.stage1.attachments);
                    self.active_attachments = load_attachment_metas(&self.vault, &msg_id_check);
                }
                let auto_urls = if !self.vault.enterprise_policy().lock_remote_content_blocked
                    && self.auto_remote_attempted_msg_id.as_deref() != Some(msg_id_check.as_str())
                    && self.resolved_remote_images.is_empty()
                    && self.remote_failed_reasons.is_empty()
                    && !cached.stage1.remote_image_urls.is_empty()
                {
                    self.vault
                        .whitelisted_urls_for_sender(&sender_for_wl, &cached.stage1.remote_image_urls)
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                self.sandbox_caps = SandboxCapabilities {
                    status: cached.sandbox,
                    detail: cached.sandbox_detail.clone(),
                };
                if cached.sandbox != mail_core::SandboxStatus::Enforced {
                    self.security_center.probe_pending = false;
                }
                self.hovered_link = None;
                self.latest_render = Some(cached);
                self.render_in_flight = false;
                self.render_started_at = None;
                if !auto_urls.is_empty() {
                    self.auto_remote_attempted_msg_id = Some(msg_id_check);
                    self.load_remote_images_via_proxy(auto_urls, cx);
                }
                cx.notify();
                return;
            }
        }

        let needs_fetch = msg.raw_blob_uuid.is_none() && msg.uid.is_some();
        if needs_fetch {
            self.status_note = mail_core::presentation::tr(
            self.settings.language,
            "Fetching encrypted body from IMAP...",
            "正在从 IMAP 拉取加密正文...",
        )
        .to_owned();
        }
        self.render_generation = self.render_generation.saturating_add(1);
        let render_gen = self.render_generation;
        self.render_in_flight = true;
        self.render_started_at = Some(std::time::Instant::now());

        cx.spawn(async move |this, cx| {
            let (result, fetched_blob_uuid) = cx
                .background_executor()
                .spawn(async move {
                    let (raw_eml, new_blob_uuid) = match vault.ensure_raw_eml_or_fetch(
                        &msg.account_id,
                        &msg.id,
                        msg.raw_blob_uuid.as_deref(),
                        msg.uid,
                    ) {
                        Ok(pair) => pair,
                        Err(err) => (
                            format!("Raw blob unavailable: {err}").into_bytes(),
                            None,
                        ),
                    };
                    let mut guard = supervisor.lock().expect("worker supervisor lock");
                    let rendered = guard.render_message(&RenderJobInput {
                        account_id: &msg.account_id,
                        message_id: &msg.id,
                        subject_hint: &msg.subject,
                        sender_hint: &msg.sender_address,
                        plain_fallback: &msg.preview,
                        raw_eml: &raw_eml,
                        viewport_width_px: viewport_w_px,
                        scale_factor_milli: zoom_milli,
                        allow_remote_content: allow_remote,
                        resolved_remote_images: &resolved_imgs,
                        dark_mode_adapt: dark_html_adapt,
                    });
                    (rendered, new_blob_uuid)
                })
                .await;

            let _ = this.update(cx, |shell, cx| {
                if let Some(ref new_uuid) = fetched_blob_uuid {
                    if let Some(m) = shell.messages.iter_mut().find(|m| m.id == msg_id_check) {
                        m.raw_blob_uuid = Some(new_uuid.clone());
                    }
                }
                shell.refresh_outbound_ledger();
                let inserted_atts = shell
                    .vault
                    .sync_stage1_attachments_to_db(&msg_id_check, &result.stage1.attachments)
                    .unwrap_or(0);
                if inserted_atts > 0 {
                    if let Some(m) = shell.messages.iter_mut().find(|m| m.id == msg_id_check) {
                        m.has_attachments = true;
                    }
                }
                if shell.selected_msg_id == msg_id_check && shell.render_generation == render_gen {
                    if inserted_atts > 0 || shell.active_attachments.is_empty() {
                        shell.active_attachments =
                            load_attachment_metas(&shell.vault, &msg_id_check);
                    }
                    let auto_urls = if !shell.vault.enterprise_policy().lock_remote_content_blocked
                        && shell.auto_remote_attempted_msg_id.as_deref()
                            != Some(msg_id_check.as_str())
                        && shell.resolved_remote_images.is_empty()
                        && shell.remote_failed_reasons.is_empty()
                        && !result.stage1.remote_image_urls.is_empty()
                    {
                        shell
                            .vault
                            .whitelisted_urls_for_sender(
                                &sender_for_wl,
                                &result.stage1.remote_image_urls,
                            )
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let _ = shell
                        .vault
                        .index_stage1_body_for_fts(&msg_id_check, &result.stage1.plain_text);
                    shell.flush_notifications_with_settings();
                    if fetched_blob_uuid.is_some() {
                        shell.status_note = mail_core::presentation::tr(
                            shell.settings.language,
                            "Fetched & encrypted message body locally",
                            "已拉取并在本地加密保存邮件正文",
                        )
                        .to_owned();
                    }
                    shell.sandbox_caps = SandboxCapabilities {
                        status: result.sandbox,
                        detail: result.sandbox_detail.clone(),
                    };
                    if result.sandbox != mail_core::SandboxStatus::Enforced {
                        shell.security_center.probe_pending = false;
                    }
                    shell.hovered_link = None;
                    if is_cacheable_render {
                        shell.render_cache.insert(cache_key, result.clone());
                    }
                    shell.latest_render = Some(result);
                    shell.render_in_flight = false;
                    shell.render_started_at = None;
                    if !auto_urls.is_empty() {
                        shell.auto_remote_attempted_msg_id = Some(msg_id_check.clone());
                        shell.load_remote_images_via_proxy(auto_urls, cx);
                    }
                    shell.schedule_idle_reclaim(cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Pre-renders up to `PRERENDER_NEW_MAIL_BATCH_LIMIT` newest unread inbox messages in the
    /// sandboxed worker right after sync so clicking a new message paints instantaneously.
    /// Respects foreground render priority and never loads remote images or marks mail read.
    pub(crate) fn trigger_prerender_new_mail(&mut self, cx: &mut Context<Self>) {
        if !self.settings.prerender_new_mail_on_sync {
            return;
        }
        let cur_vw = self.last_reader_viewport_w;
        let cur_zoom = self.zoom_milli;
        let cur_dark = self.settings.dark_html_adapt;
        let candidates: Vec<MessageRecord> = self
            .vault
            .search_messages(None, Some("inbox"), "", 40)
            .unwrap_or_default()
            .into_iter()
            .filter(|m| {
                m.unread
                    && !self.render_cache.contains(&super::RenderCacheKey {
                        message_id: m.id.clone(),
                        viewport_width_px: cur_vw,
                        scale_factor_milli: cur_zoom,
                        dark_mode_adapt: cur_dark,
                        remote_images_fingerprint: 0,
                    })
            })
            .take(super::PRERENDER_NEW_MAIL_BATCH_LIMIT)
            .collect();
        if candidates.is_empty() {
            return;
        }

        self.prerender_generation = self.prerender_generation.saturating_add(1);
        let gen = self.prerender_generation;
        self.prerender_in_flight = true;
        let vault = self.vault.clone();
        let supervisor = Arc::clone(&self.supervisor);

        cx.spawn(async move |this, cx| {
            for msg in candidates {
                // Yield whenever a foreground user click is actively rendering so foreground
                // navigation always grabs the worker lock first.
                let mut job_params: Option<(u32, u32, bool)> = None;
                for _ in 0..40 {
                    let state = this
                        .read_with(cx, |shell, _| {
                            if !shell.settings.prerender_new_mail_on_sync
                                || shell.prerender_generation != gen
                            {
                                return (false, false, 0, 0, false, true);
                            }
                            let key = super::RenderCacheKey {
                                message_id: msg.id.clone(),
                                viewport_width_px: shell.last_reader_viewport_w,
                                scale_factor_milli: shell.zoom_milli,
                                dark_mode_adapt: shell.settings.dark_html_adapt,
                                remote_images_fingerprint: 0,
                            };
                            let already_cached = shell.render_cache.contains(&key);
                            let fg_busy = shell.render_in_flight;
                            (
                                true,
                                fg_busy,
                                shell.last_reader_viewport_w,
                                shell.zoom_milli,
                                shell.settings.dark_html_adapt,
                                already_cached,
                            )
                        })
                        .unwrap_or((false, false, 0, 0, false, true));

                    let (still_active, fg_busy, vw, zoom, dark, already_cached) = state;
                    if !still_active {
                        return;
                    }
                    if already_cached {
                        job_params = None;
                        break;
                    }
                    if !fg_busy {
                        job_params = Some((vw, zoom, dark));
                        break;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(150))
                        .await;
                }

                let Some((vw, zoom, dark)) = job_params else {
                    continue;
                };

                let v_bg = vault.clone();
                let sup_bg = Arc::clone(&supervisor);
                let msg_bg = msg.clone();
                let (rendered, fetched_blob_uuid) = cx
                    .background_executor()
                    .spawn(async move {
                        let (raw_eml, new_blob_uuid) = match v_bg.ensure_raw_eml_or_fetch(
                            &msg_bg.account_id,
                            &msg_bg.id,
                            msg_bg.raw_blob_uuid.as_deref(),
                            msg_bg.uid,
                        ) {
                            Ok(pair) => pair,
                            Err(_) => return (None, None),
                        };
                        let empty_imgs = HashMap::new();
                        let mut guard = sup_bg.lock().expect("worker supervisor lock");
                        let res = guard.render_message(&RenderJobInput {
                            account_id: &msg_bg.account_id,
                            message_id: &msg_bg.id,
                            subject_hint: &msg_bg.subject,
                            sender_hint: &msg_bg.sender_address,
                            plain_fallback: &msg_bg.preview,
                            raw_eml: &raw_eml,
                            viewport_width_px: vw,
                            scale_factor_milli: zoom,
                            allow_remote_content: false,
                            resolved_remote_images: &empty_imgs,
                            dark_mode_adapt: dark,
                        });
                        (Some(res), new_blob_uuid)
                    })
                    .await;

                let Some(result) = rendered else {
                    continue;
                };
                let msg_id = msg.id.clone();
                let _ = this.update(cx, |shell, cx| {
                    if let Some(ref new_uuid) = fetched_blob_uuid {
                        if let Some(m) = shell.messages.iter_mut().find(|m| m.id == msg_id) {
                            m.raw_blob_uuid = Some(new_uuid.clone());
                        }
                        shell.refresh_outbound_ledger();
                    }
                    let inserted_atts = shell
                        .vault
                        .sync_stage1_attachments_to_db(&msg_id, &result.stage1.attachments)
                        .unwrap_or(0);
                    if inserted_atts > 0 {
                        if let Some(m) = shell.messages.iter_mut().find(|m| m.id == msg_id) {
                            m.has_attachments = true;
                        }
                    }
                    let _ = shell
                        .vault
                        .index_stage1_body_for_fts(&msg_id, &result.stage1.plain_text);

                    let cache_key = super::RenderCacheKey {
                        message_id: msg_id.clone(),
                        viewport_width_px: vw,
                        scale_factor_milli: zoom,
                        dark_mode_adapt: dark,
                        remote_images_fingerprint: 0,
                    };
                    shell.render_cache.insert(cache_key, result.clone());

                    if shell.selected_msg_id == msg_id
                        && shell.latest_render.is_none()
                        && shell.last_reader_viewport_w == vw
                        && shell.zoom_milli == zoom
                        && shell.settings.dark_html_adapt == dark
                    {
                        if inserted_atts > 0 || shell.active_attachments.is_empty() {
                            shell.active_attachments =
                                load_attachment_metas(&shell.vault, &msg_id);
                        }
                        shell.latest_render = Some(result);
                        shell.render_in_flight = false;
                        shell.render_started_at = None;
                        cx.notify();
                    }
                });
            }

            let _ = this.update(cx, |shell, cx| {
                if shell.prerender_generation == gen {
                    shell.prerender_in_flight = false;
                    cx.notify();
                }
            });
        })
        .detach();
    }
}

pub(crate) fn run_bounded_worker_precache(
    vault: &LocalMailVault,
    supervisor: &Arc<Mutex<WorkerSupervisor>>,
    limit: usize,
) -> String {
    let candidates = vault.next_precache_candidates(2, limit).unwrap_or_default();
    if candidates.is_empty() {
        return "Precache up to date (0 pending messages).".to_owned();
    }
    let mut done = 0usize;
    for msg in candidates {
        let raw_eml = vault
            .load_raw_eml(&msg.account_id, msg.raw_blob_uuid.as_deref())
            .unwrap_or_else(|_| msg.preview.as_bytes().to_vec());
        let render_res = {
            let mut guard = supervisor.lock().expect("worker supervisor lock");
            guard.render_message(&RenderJobInput {
                account_id: &msg.account_id,
                message_id: &msg.id,
                subject_hint: &msg.subject,
                sender_hint: &msg.sender_address,
                plain_fallback: &msg.preview,
                raw_eml: &raw_eml,
                viewport_width_px: 720,
                scale_factor_milli: 1000,
                allow_remote_content: false,
                resolved_remote_images: &HashMap::new(),
                dark_mode_adapt: false,
            })
        };
        if vault
            .index_stage1_body_for_fts(&msg.id, &render_res.stage1.plain_text)
            .is_ok()
        {
            done += 1;
        }
    }
    format!("Precached {done} message bodies into FTS5 via sandboxed Worker.")
}
