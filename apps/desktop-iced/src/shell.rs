//! Pure-CPU Iced (`tiny-skia`) 5-zone desktop shell (`tmail-desktop-iced`).
//! Consumes `mail-app-host` (`LocalMailVault` + `WorkerSupervisor` with `PixelFormat::Rgba8`)
//! and `mail-core::presentation::tokens` with zero GPU shaders and zero raw hex/radius literals.

use crate::gallery::render_gallery;
use crate::theme::{IcedPalette, btn_style, panel_style};
use iced::keyboard::{self, Key, Modifiers, key::Named};
use iced::widget::{
    Space, button, column, container, horizontal_rule, image, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length, Subscription, Task, Theme};
use mail_app_host::storage_bridge::{LocalMailVault, OutboundProtectionMode};
use mail_app_host::worker_client::{
    PdfPreviewJobInput, RawWorkerPdfPreviewResult, RawWorkerRenderResult, RenderJobInput,
    WorkerSupervisor,
};
use mail_core::domain::{
    AccountRecord, AppSettingsRecord, AttachmentRecord, AuthMode, ComposeBodyMode, FolderRecord,
    MessageRecord, PgpKeyRecord, QuarantineEntry, RemoteWhitelistRule, SmimeCertRecord,
    SpamModelStats,
};
use mail_core::ipc::LinkHitTarget;
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::presentation::tokens::LAYOUT;
use mail_core::presentation::{BadgeTone, MessageDensity, scan_badge_display};
use mail_core::{PixelFormat, SandboxStatus, ScanState};
use mail_platform::{SandboxAuditReport, reclaim_idle_heap};
use mail_protocol::AnonymousOutboundPolicy;
use mail_security::openpgp::DecryptedMailReport;
use mail_security::scanner::EngineProbeStatus;
use mail_security::spam_filter::{SpamAssessment, SpamVerdict};
use mail_security::url_guard::inspect_outbound_link;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcedTab {
    Inbox,
    Compose,
    SecurityCenter,
    Gallery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcedSecurityTab {
    Quarantine,
    Ledger,
    Whitelist,
    Engines,
    Keys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcedQuickFilter {
    All,
    Unread,
    Starred,
}

#[derive(Debug, Clone)]
pub enum Message {
    SwitchTab(IcedTab),
    SwitchSecurityTab(IcedSecurityTab),
    SelectAccount(Option<String>),
    SelectFolder(String),
    OpenMail(String),
    SearchChanged(String),
    SetQuickFilter(IcedQuickFilter),
    CycleDensity,
    ToggleDark,
    ToggleHighContrast,
    TogglePlainText,
    ToggleWizard,
    WizardPreset(String),
    WizardEmailChanged(String),
    WizardSecretChanged(String),
    WizardJmapUrlChanged(String),
    SaveWizardAccount,
    TriggerSyncActive,
    TriggerSyncAll,
    SyncFinished(Result<String, String>),
    LoadRemoteOnce,
    RemoteImagesLoaded(Result<(usize, usize, HashMap<String, String>), String>),
    DecryptSelected,
    PreviewPdf(Box<AttachmentRecord>),
    MarkSpam(bool),
    ComposeToChanged(String),
    ComposeSubjectChanged(String),
    ComposeBodyChanged(String),
    CycleComposeProtection,
    ToggleComposeMarkdown,
    SendCompose,
    DeleteQuarantine(String),
    ClearLedger,
    RevokeWhitelist(String),
    RefreshSecurityEngines,
    RunEicarSelfTest,
    ExportComplianceAudit,
    GeneratePgpKey,
    GenerateSmimeCert,
    ResetSpamModel,
    ToggleFindBar,
    FindQueryChanged(String),
    StepMailSelection(i32),
    DismissOverlays,
    RequestOpenLink(LinkHitTarget),
    ConfirmOpenLink(String),
    CopyVerifiedLink(String),
    SmokeExit,
}

pub struct TmailIced {
    vault: LocalMailVault,
    supervisor: Arc<Mutex<WorkerSupervisor>>,
    settings: AppSettingsRecord,
    cli_high_contrast: bool,
    smoke_exit_ms: Option<u64>,
    active_tab: IcedTab,
    security_tab: IcedSecurityTab,
    accounts: Vec<AccountRecord>,
    active_account_id: Option<String>,
    folders: Vec<FolderRecord>,
    active_folder_id: String,
    messages: Vec<MessageRecord>,
    selected_msg_id: String,
    active_attachments: Vec<AttachmentRecord>,
    search_query: String,
    quick_filter: IcedQuickFilter,
    density: MessageDensity,
    prefer_plain_text: bool,
    resolved_remote_images: HashMap<String, String>,
    allow_remote_for_current: bool,
    latest_render: Option<RawWorkerRenderResult>,
    decrypted_report: Option<DecryptedMailReport>,
    pdf_preview: Option<RawWorkerPdfPreviewResult>,
    spam_assessment: Option<SpamAssessment>,
    ledger_entries: Vec<OutboundLedgerEntry>,
    quarantine_entries: Vec<QuarantineEntry>,
    whitelist_rules: Vec<RemoteWhitelistRule>,
    pgp_keys: Vec<PgpKeyRecord>,
    smime_certs: Vec<SmimeCertRecord>,
    spam_stats: SpamModelStats,
    engine_status: EngineProbeStatus,
    sandbox_audit: SandboxAuditReport,
    wizard_open: bool,
    wizard_provider: String,
    wizard_email: String,
    wizard_secret: String,
    wizard_jmap_url: String,
    compose_to: String,
    compose_subject: String,
    compose_body: String,
    compose_markdown: bool,
    compose_protection: OutboundProtectionMode,
    find_open: bool,
    find_query: String,
    confirm_link_target: Option<LinkHitTarget>,
    status_note: String,
}

impl TmailIced {
    pub fn new(
        initial_gallery: bool,
        cli_high_contrast: bool,
        smoke_exit_ms: Option<u64>,
        vault: LocalMailVault,
    ) -> (Self, Task<Message>) {
        let settings = vault.load_settings();
        let accounts = vault.list_accounts().unwrap_or_default();
        let folders = vault.list_folders(None).unwrap_or_default();
        let active_folder_id = "inbox".to_owned();
        let messages = vault
            .search_messages(None, Some(&active_folder_id), "", 200)
            .unwrap_or_default();
        let selected_msg_id = messages.first().map(|m| m.id.clone()).unwrap_or_default();
        let active_attachments = if selected_msg_id.is_empty() {
            Vec::new()
        } else {
            vault.list_attachments(&selected_msg_id).unwrap_or_default()
        };
        let ledger_entries = vault.recent_ledger_entries(20).unwrap_or_default();
        let quarantine_entries = vault.list_quarantined_attachments().unwrap_or_default();
        let whitelist_rules = vault.list_remote_whitelist().unwrap_or_default();
        let pgp_keys = vault.list_pgp_keys().unwrap_or_default();
        let smime_certs = vault.list_smime_certs().unwrap_or_default();
        let spam_stats = vault.load_spam_model_stats().unwrap_or_default();
        let engine_status = vault.probe_security_engine_status();
        let sandbox_audit = vault.probe_sandbox_audit();
        let supervisor = Arc::new(Mutex::new(WorkerSupervisor::discover()));

        let mut app = Self {
            vault,
            supervisor,
            settings,
            cli_high_contrast,
            smoke_exit_ms,
            active_tab: if initial_gallery {
                IcedTab::Gallery
            } else {
                IcedTab::Inbox
            },
            security_tab: IcedSecurityTab::Quarantine,
            accounts,
            active_account_id: None,
            folders,
            active_folder_id,
            messages,
            selected_msg_id,
            active_attachments,
            search_query: String::new(),
            quick_filter: IcedQuickFilter::All,
            density: MessageDensity::Comfortable,
            prefer_plain_text: false,
            resolved_remote_images: HashMap::new(),
            allow_remote_for_current: false,
            latest_render: None,
            decrypted_report: None,
            pdf_preview: None,
            spam_assessment: None,
            ledger_entries,
            quarantine_entries,
            whitelist_rules,
            pgp_keys,
            smime_certs,
            spam_stats,
            engine_status,
            sandbox_audit,
            wizard_open: false,
            wizard_provider: "jmap".to_owned(),
            wizard_email: String::new(),
            wizard_secret: String::new(),
            wizard_jmap_url: "https://api.fastmail.com/.well-known/jmap".to_owned(),
            compose_to: String::new(),
            compose_subject: String::new(),
            compose_body: String::new(),
            compose_markdown: false,
            compose_protection: OutboundProtectionMode::None,
            find_open: false,
            find_query: String::new(),
            confirm_link_target: None,
            status_note: "Pure-CPU Software Rendering (Iced tiny-skia · RGBA8) Ready".to_owned(),
        };
        app.render_selected_sync();
        (app, Task::none())
    }

    fn palette(&self) -> IcedPalette {
        IcedPalette::from_config(
            self.settings.dark_mode,
            self.settings.high_contrast || self.cli_high_contrast,
            f32::from(self.settings.radius_base),
        )
    }

    pub fn theme(&self) -> Theme {
        self.palette().to_iced_theme()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let keys = keyboard::on_key_press(|key, modifiers| shortcut_message_for_key(&key, modifiers));
        match self.smoke_exit_ms {
            Some(ms) => Subscription::batch([
                keys,
                iced::time::every(Duration::from_millis(ms)).map(|_| Message::SmokeExit),
            ]),
            None => keys,
        }
    }

    fn reload_messages(&mut self) {
        self.messages = self
            .vault
            .search_messages(
                self.active_account_id.as_deref(),
                Some(&self.active_folder_id),
                &self.search_query,
                200,
            )
            .unwrap_or_default();
        if !self.messages.iter().any(|m| m.id == self.selected_msg_id) {
            self.selected_msg_id = self
                .messages
                .first()
                .map(|m| m.id.clone())
                .unwrap_or_default();
        }
        self.active_attachments = if self.selected_msg_id.is_empty() {
            Vec::new()
        } else {
            self.vault
                .list_attachments(&self.selected_msg_id)
                .unwrap_or_default()
        };
    }

    fn current_message(&self) -> Option<&MessageRecord> {
        self.messages.iter().find(|m| m.id == self.selected_msg_id)
    }

    fn render_selected_sync(&mut self) {
        let Some(msg) = self.current_message().cloned() else {
            self.latest_render = None;
            self.spam_assessment = None;
            return;
        };
        let (raw_eml, fetched_blob) = match self.vault.ensure_raw_eml_or_fetch(
            &msg.account_id,
            &msg.id,
            msg.raw_blob_uuid.as_deref(),
            msg.uid,
        ) {
            Ok((bytes, new_uuid)) => (bytes, new_uuid),
            Err(_) => (msg.preview.as_bytes().to_vec(), None),
        };
        if let Some(new_uuid) = fetched_blob {
            if let Some(m) = self.messages.iter_mut().find(|m| m.id == msg.id) {
                m.raw_blob_uuid = Some(new_uuid);
            }
            self.ledger_entries = self.vault.recent_ledger_entries(20).unwrap_or_default();
        }
        let res = if let Ok(mut sup) = self.supervisor.lock() {
            sup.render_message_with_format(
                &RenderJobInput {
                    account_id: &msg.account_id,
                    message_id: &msg.id,
                    subject_hint: &msg.subject,
                    sender_hint: &msg.sender_address,
                    plain_fallback: &msg.preview,
                    raw_eml: &raw_eml,
                    viewport_width_px: 720,
                    scale_factor_milli: 1000,
                    allow_remote_content: self.allow_remote_for_current,
                    resolved_remote_images: &self.resolved_remote_images,
                    dark_mode_adapt: self.settings.dark_html_adapt,
                },
                PixelFormat::Rgba8,
            )
        } else {
            return;
        };
        self.spam_assessment = self
            .vault
            .assess_message_spam(&msg, &res.stage1.plain_text)
            .ok();
        self.latest_render = Some(res);
    }

    fn refresh_security_data(&mut self) {
        self.ledger_entries = self.vault.recent_ledger_entries(20).unwrap_or_default();
        self.quarantine_entries = self.vault.list_quarantined_attachments().unwrap_or_default();
        self.whitelist_rules = self.vault.list_remote_whitelist().unwrap_or_default();
        self.pgp_keys = self.vault.list_pgp_keys().unwrap_or_default();
        self.smime_certs = self.vault.list_smime_certs().unwrap_or_default();
        self.spam_stats = self.vault.load_spam_model_stats().unwrap_or_default();
        self.engine_status = self.vault.probe_security_engine_status();
        self.sandbox_audit = self.vault.probe_sandbox_audit();
    }

    fn reclaim_at_boundary(&self) {
        let _ = self.vault.shrink_db_memory();
        let _ = reclaim_idle_heap();
    }

    pub fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::SmokeExit => return iced::exit(),
            Message::SwitchTab(tab) => {
                self.active_tab = tab;
                if tab == IcedTab::SecurityCenter {
                    self.refresh_security_data();
                }
                self.reclaim_at_boundary();
            }
            Message::SwitchSecurityTab(tab) => {
                self.security_tab = tab;
                self.refresh_security_data();
            }
            Message::SelectAccount(acct) => {
                self.active_account_id = acct;
                self.reload_messages();
                self.render_selected_sync();
                self.reclaim_at_boundary();
            }
            Message::SelectFolder(fid) => {
                self.active_folder_id = fid;
                self.reload_messages();
                self.render_selected_sync();
                self.reclaim_at_boundary();
            }
            Message::OpenMail(mid) => {
                self.selected_msg_id = mid;
                self.resolved_remote_images.clear();
                self.allow_remote_for_current = false;
                self.decrypted_report = None;
                self.pdf_preview = None;
                self.confirm_link_target = None;
                self.active_attachments = self
                    .vault
                    .list_attachments(&self.selected_msg_id)
                    .unwrap_or_default();
                self.render_selected_sync();
            }
            Message::SearchChanged(q) => {
                self.search_query = q;
                self.reload_messages();
            }
            Message::SetQuickFilter(f) => {
                self.quick_filter = f;
            }
            Message::CycleDensity => {
                self.density = match self.density {
                    MessageDensity::Compact => MessageDensity::Comfortable,
                    MessageDensity::Comfortable => MessageDensity::List,
                    MessageDensity::List => MessageDensity::Compact,
                };
            }
            Message::ToggleDark => {
                self.settings.dark_mode = !self.settings.dark_mode;
                let _ = self.vault.save_settings(&self.settings);
            }
            Message::ToggleHighContrast => {
                self.settings.high_contrast = !self.settings.high_contrast;
                let _ = self.vault.save_settings(&self.settings);
            }
            Message::TogglePlainText => {
                self.prefer_plain_text = !self.prefer_plain_text;
            }
            Message::ToggleWizard => {
                self.wizard_open = !self.wizard_open;
            }
            Message::WizardPreset(p) => {
                self.wizard_provider = p;
            }
            Message::WizardEmailChanged(v) => {
                self.wizard_email = v;
            }
            Message::WizardSecretChanged(v) => {
                self.wizard_secret = v;
            }
            Message::WizardJmapUrlChanged(v) => {
                self.wizard_jmap_url = v;
            }
            Message::SaveWizardAccount => {
                let res = if self.wizard_provider == "jmap" {
                    self.vault.save_jmap_account_endpoint(
                        None,
                        &self.wizard_email,
                        &self.wizard_jmap_url,
                        &self.wizard_secret,
                    )
                } else {
                    self.vault.save_or_update_configured_account(
                        None,
                        &self.wizard_provider,
                        &self.wizard_email,
                        "mail.example.invalid",
                        993,
                        "smtp.example.invalid",
                        465,
                        AuthMode::AppPassword,
                        None,
                        &self.wizard_secret,
                        false,
                        None,
                    )
                };
                match res {
                    Ok(acct_id) => {
                        self.accounts = self.vault.list_accounts().unwrap_or_default();
                        self.folders = self.vault.list_folders(None).unwrap_or_default();
                        self.active_account_id = Some(acct_id.clone());
                        self.wizard_open = false;
                        self.status_note = format!("Saved encrypted account {acct_id}");
                    }
                    Err(err) => {
                        self.status_note = format!("Account save error: {err}");
                    }
                }
            }
            Message::TriggerSyncActive => {
                let Some(aid) = self
                    .active_account_id
                    .clone()
                    .or_else(|| self.accounts.first().map(|a| a.id.clone()))
                else {
                    return Task::none();
                };
                self.status_note = format!("Syncing {aid}...");
                let vault = self.vault.clone();
                return Task::perform(
                    async move { vault.sync_account_now(&aid) },
                    Message::SyncFinished,
                );
            }
            Message::TriggerSyncAll => {
                self.status_note = "Multi-account incremental sync (IMAP + JMAP)...".to_owned();
                let vault = self.vault.clone();
                return Task::perform(
                    async move {
                        vault.sync_all_accounts_incremental().map(|s| {
                            format!(
                                "Multi-sync: {}/{} ok ({} backoff, {} failed)",
                                s.synced_ok, s.accounts_checked, s.skipped_backoff, s.failed
                            )
                        })
                    },
                    Message::SyncFinished,
                );
            }
            Message::SyncFinished(res) => {
                match res {
                    Ok(msg) => self.status_note = msg,
                    Err(err) => self.status_note = format!("Sync error: {err}"),
                }
                self.accounts = self.vault.list_accounts().unwrap_or_default();
                self.folders = self.vault.list_folders(None).unwrap_or_default();
                self.ledger_entries = self.vault.recent_ledger_entries(20).unwrap_or_default();
                self.reload_messages();
            }
            Message::LoadRemoteOnce => {
                if self.vault.enterprise_policy().lock_remote_content_blocked {
                    self.status_note =
                        "Blocked by Enterprise Policy (lock_remote_content_blocked = true)."
                            .to_owned();
                    return Task::none();
                }
                let urls = self
                    .latest_render
                    .as_ref()
                    .map(|r| r.stage1.remote_image_urls.clone())
                    .unwrap_or_default();
                if urls.is_empty() {
                    return Task::none();
                }
                let vault = self.vault.clone();
                return Task::perform(
                    async move {
                        vault.fetch_remote_images(&urls).map(|s| {
                            (s.fetched_count, s.blocked_count, s.resolved_data_uris)
                        })
                    },
                    Message::RemoteImagesLoaded,
                );
            }
            Message::RemoteImagesLoaded(res) => {
                match res {
                    Ok((loaded, blocked, uris)) => {
                        self.resolved_remote_images = uris;
                        self.allow_remote_for_current = loaded > 0;
                        self.status_note =
                            format!("Privacy Proxy: {loaded} loaded, {blocked} blocked");
                        self.render_selected_sync();
                    }
                    Err(err) => {
                        self.status_note = format!("Privacy Proxy blocked: {err}");
                    }
                }
                self.ledger_entries = self.vault.recent_ledger_entries(20).unwrap_or_default();
            }
            Message::DecryptSelected => {
                let Some(msg) = self.current_message().cloned() else {
                    return Task::none();
                };
                let res = self
                    .vault
                    .decrypt_and_rescan_message(
                        &msg.account_id,
                        &msg.id,
                        msg.raw_blob_uuid.as_deref(),
                    )
                    .or_else(|_| {
                        self.vault.decrypt_and_verify_smime_message(
                            &msg.account_id,
                            &msg.id,
                            msg.raw_blob_uuid.as_deref(),
                        )
                    });
                match res {
                    Ok(rep) => {
                        self.status_note = "Decrypted & verified E2EE message locally.".to_owned();
                        self.decrypted_report = Some(rep);
                    }
                    Err(err) => {
                        self.status_note = format!("Decrypt/Verify failed: {err}");
                    }
                }
            }
            Message::PreviewPdf(att) => {
                let Some(msg) = self.current_message().cloned() else {
                    return Task::none();
                };
                let (_aid, bytes) = match self.vault.load_pdf_bytes_for_preview(&msg.id, &att.part_id) {
                    Ok(b) => b,
                    Err(err) => {
                        self.status_note = format!("PDF load failed: {err}");
                        return Task::none();
                    }
                };
                if let Ok(mut sup) = self.supervisor.lock() {
                    match sup.preview_pdf_attachment_with_format(
                        &PdfPreviewJobInput {
                            account_id: &msg.account_id,
                            attachment_id: &att.id,
                            filename: &att.filename,
                            raw_pdf: &bytes,
                            viewport_width_px: 720,
                            scale_factor_milli: 1000,
                            dark_mode_adapt: self.settings.dark_html_adapt,
                        },
                        PixelFormat::Rgba8,
                    ) {
                        Ok(res) => {
                            self.status_note = format!(
                                "Sandboxed PDF preview: {} page(s), {} threat(s) stripped",
                                res.result.page_count,
                                res.result.stripped_threats.len()
                            );
                            self.pdf_preview = Some(res);
                        }
                        Err(err) => {
                            self.status_note = format!("PDF preview failed: {err}");
                        }
                    }
                }
            }
            Message::MarkSpam(is_spam) => {
                let Some(msg) = self.current_message().cloned() else {
                    return Task::none();
                };
                let body = self
                    .latest_render
                    .as_ref()
                    .map(|r| r.stage1.plain_text.clone())
                    .unwrap_or_else(|| msg.preview.clone());
                match self.vault.train_message_spam_feedback(&msg, &body, is_spam) {
                    Ok(stats) => {
                        self.spam_stats = stats;
                        let target = if is_spam { "spam" } else { "inbox" };
                        let _ = self
                            .vault
                            .move_message_folder(&msg.account_id, &msg.id, target);
                        self.status_note = if is_spam {
                            "Marked as Spam & trained local Bayesian model.".to_owned()
                        } else {
                            "Marked Not Spam & moved to Inbox.".to_owned()
                        };
                        self.reload_messages();
                        self.render_selected_sync();
                    }
                    Err(err) => {
                        self.status_note = format!("Spam feedback failed: {err}");
                    }
                }
            }
            Message::ComposeToChanged(v) => self.compose_to = v,
            Message::ComposeSubjectChanged(v) => self.compose_subject = v,
            Message::ComposeBodyChanged(v) => self.compose_body = v,
            Message::CycleComposeProtection => {
                self.compose_protection = match self.compose_protection {
                    OutboundProtectionMode::None => OutboundProtectionMode::PgpMime,
                    OutboundProtectionMode::PgpMime => OutboundProtectionMode::Smime,
                    OutboundProtectionMode::Smime => OutboundProtectionMode::None,
                };
            }
            Message::ToggleComposeMarkdown => {
                self.compose_markdown = !self.compose_markdown;
            }
            Message::SendCompose => {
                let Some(acct) = self
                    .active_account_id
                    .as_ref()
                    .and_then(|id| self.accounts.iter().find(|a| &a.id == id))
                    .or_else(|| self.accounts.first())
                else {
                    self.status_note = "No sender account available.".to_owned();
                    return Task::none();
                };
                let to_list: Vec<String> = self
                    .compose_to
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                let mode = if self.compose_markdown {
                    ComposeBodyMode::Markdown
                } else {
                    ComposeBodyMode::PlainText
                };
                match self.vault.send_composed_email(
                    None,
                    &acct.id,
                    &acct.email,
                    &to_list,
                    &[],
                    &[],
                    &self.compose_subject,
                    mode,
                    &self.compose_body,
                    None,
                    None,
                    &[],
                    false,
                    AnonymousOutboundPolicy::default(),
                    u64::from(self.settings.undo_send_delay_secs),
                    self.compose_protection,
                ) {
                    Ok(rec) => {
                        self.status_note = format!("Queued outbound message {}", rec.id);
                        self.compose_to.clear();
                        self.compose_subject.clear();
                        self.compose_body.clear();
                        self.active_tab = IcedTab::Inbox;
                    }
                    Err(err) => {
                        self.status_note = format!("Send blocked: {err}");
                    }
                }
            }
            Message::DeleteQuarantine(id) => {
                if self.vault.delete_quarantined_item(&id).unwrap_or(false) {
                    self.refresh_security_data();
                    self.status_note = "Quarantined item deleted permanently.".to_owned();
                }
            }
            Message::ClearLedger => {
                let _ = self.vault.clear_outbound_ledger();
                self.refresh_security_data();
            }
            Message::RevokeWhitelist(id) => {
                let _ = self.vault.remove_remote_whitelist(&id);
                self.refresh_security_data();
            }
            Message::RefreshSecurityEngines => {
                self.refresh_security_data();
            }
            Message::RunEicarSelfTest => {
                let rep = self.vault.run_eicar_self_test();
                self.status_note = format!("EICAR self-test: {:?} ({})", rep.state, rep.detail);
            }
            Message::ExportComplianceAudit => {
                let dir = std::env::current_dir()
                    .unwrap_or_else(|_| std::env::temp_dir())
                    .join(".cache/tmail-compliance-audit");
                match self.vault.export_compliance_audit_json(&dir) {
                    Ok(p) => {
                        self.status_note =
                            format!("Compliance audit JSON exported (zero-leak): {}", p.display());
                    }
                    Err(err) => {
                        self.status_note = format!("Compliance audit failed: {err}");
                    }
                }
            }
            Message::GeneratePgpKey => {
                let (aid, email) = self
                    .accounts
                    .first()
                    .map(|a| (a.id.clone(), a.email.clone()))
                    .unwrap_or_else(|| ("work".to_owned(), "sec-ops@corp.invalid".to_owned()));
                match self.vault.generate_account_pgp_key(&aid, &email) {
                    Ok(k) => {
                        self.refresh_security_data();
                        self.status_note = format!("Generated OpenPGP key for {}", k.email);
                    }
                    Err(e) => self.status_note = format!("PGP keygen failed: {e}"),
                }
            }
            Message::GenerateSmimeCert => {
                let (aid, email) = self
                    .accounts
                    .first()
                    .map(|a| (a.id.clone(), a.email.clone()))
                    .unwrap_or_else(|| ("work".to_owned(), "sec-ops@corp.invalid".to_owned()));
                match self.vault.generate_account_smime_cert(&aid, &email, &email) {
                    Ok(c) => {
                        self.refresh_security_data();
                        self.status_note = format!("Generated S/MIME 4.0 cert for {}", c.email);
                    }
                    Err(e) => self.status_note = format!("S/MIME keygen failed: {e}"),
                }
            }
            Message::ResetSpamModel => {
                let _ = self.vault.reset_spam_model();
                self.refresh_security_data();
                self.status_note = "Reset local Bayesian spam model weights.".to_owned();
            }
            Message::ToggleFindBar => {
                self.find_open = !self.find_open;
                if !self.find_open {
                    self.find_query.clear();
                }
            }
            Message::FindQueryChanged(q) => {
                self.find_query = q;
            }
            Message::StepMailSelection(delta) => {
                if self.active_tab == IcedTab::Inbox && !self.messages.is_empty() {
                    let cur = self
                        .messages
                        .iter()
                        .position(|m| m.id == self.selected_msg_id)
                        .unwrap_or(0) as i32;
                    let next = (cur + delta).clamp(0, self.messages.len().saturating_sub(1) as i32)
                        as usize;
                    let mid = self.messages[next].id.clone();
                    return self.update(Message::OpenMail(mid));
                }
            }
            Message::DismissOverlays => {
                self.wizard_open = false;
                self.find_open = false;
                self.confirm_link_target = None;
            }
            Message::RequestOpenLink(target) => {
                self.confirm_link_target = Some(target);
            }
            Message::ConfirmOpenLink(safe_url) => {
                match open_verified_external_url(&safe_url) {
                    Ok(()) => {
                        self.status_note = "Opened verified external link in system browser.".to_owned();
                    }
                    Err(err) => {
                        self.status_note = err;
                    }
                }
                self.confirm_link_target = None;
            }
            Message::CopyVerifiedLink(safe_url) => {
                self.confirm_link_target = None;
                self.status_note = "Copied sanitized link to clipboard.".to_owned();
                return iced::clipboard::write(safe_url);
            }
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        let p = self.palette();

        let top_bar = self.view_top_bar(&p);
        let body: Element<'_, Message> = match self.active_tab {
            IcedTab::Inbox => self.view_inbox_workspace(&p),
            IcedTab::Compose => self.view_composer(&p),
            IcedTab::SecurityCenter => self.view_security_center(&p),
            IcedTab::Gallery => render_gallery(&p),
        };
        let status_bar = container(
            text(format!(
                "{} · {} · CPU tiny-skia",
                self.vault.posture.mode_label, self.status_note
            ))
            .size(11)
            .color(p.text_secondary),
        )
        .padding([4, 12])
        .width(Length::Fill)
        .style(move |_| panel_style(p.chrome, p.border_subtle, 0.0, p.text_secondary));

        let mut root_col = column![top_bar, horizontal_rule(1)];
        if self.wizard_open {
            root_col = root_col.push(self.view_wizard(&p)).push(horizontal_rule(1));
        }
        root_col = root_col.push(body).push(horizontal_rule(1)).push(status_bar);

        container(root_col)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_| panel_style(p.reader, p.border_subtle, 0.0, p.text_primary))
            .into()
    }

    fn view_top_bar(&self, p: &IcedPalette) -> Element<'_, Message> {
        let p = *p;
        let nav_btn = |label: &'static str, tab: IcedTab| {
            let active = self.active_tab == tab;
            button(text(label).size(12))
                .padding([5, 10])
                .style(move |_, _| {
                    btn_style(
                        if active { p.selected } else { p.subtle_fill },
                        if active { p.accent } else { p.text_primary },
                        if active { p.accent } else { p.border_subtle },
                        p.r_md,
                    )
                })
                .on_press(Message::SwitchTab(tab))
        };

        let sec_label = if self.quarantine_entries.is_empty() {
            "Security Center"
        } else {
            "Security Center (!)"
        };

        container(
            row![
                text("Tmail (CPU / Iced)").size(13).color(p.text_primary),
                nav_btn("Inbox", IcedTab::Inbox),
                nav_btn("Compose", IcedTab::Compose),
                nav_btn(sec_label, IcedTab::SecurityCenter),
                nav_btn("Gallery", IcedTab::Gallery),
                Space::with_width(Length::Fill),
                button(text(format!("Ledger ({})", self.ledger_entries.len())).size(11))
                    .padding([4, 8])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_secondary, p.border_subtle, p.r_sm))
                    .on_press(Message::SwitchTab(IcedTab::SecurityCenter)),
                button(text(if p.is_dark { "Light" } else { "Dark" }).size(11))
                    .padding([4, 8])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_primary, p.border_subtle, p.r_sm))
                    .on_press(Message::ToggleDark),
                button(text(if p.is_high_contrast { "AAA: On" } else { "AAA: Off" }).size(11))
                    .padding([4, 8])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_primary, p.border_subtle, p.r_sm))
                    .on_press(Message::ToggleHighContrast),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .width(Length::Fill)
        .style(move |_| panel_style(p.chrome, p.border_subtle, 0.0, p.text_primary))
        .into()
    }

    fn view_wizard(&self, p: &IcedPalette) -> Element<'_, Message> {
        let p = *p;
        let preset_btn = |id: &'static str, label: &'static str| {
            let active = self.wizard_provider == id;
            button(text(label).size(11))
                .padding([4, 8])
                .style(move |_, _| {
                    btn_style(
                        if active { p.selected } else { p.subtle_fill },
                        if active { p.accent } else { p.text_primary },
                        if active { p.accent } else { p.border_subtle },
                        p.r_md,
                    )
                })
                .on_press(Message::WizardPreset(id.to_owned()))
        };

        let mut col = column![
            row![
                text("Encrypted Account & JMAP / IMAP Wizard").size(13),
                Space::with_width(Length::Fill),
                button(text("Close").size(11))
                    .padding([4, 8])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_secondary, p.border_subtle, p.r_sm))
                    .on_press(Message::ToggleWizard),
            ]
            .align_y(Alignment::Center),
            row![
                preset_btn("jmap", "JMAP (RFC 8621)"),
                preset_btn("gmail", "Gmail"),
                preset_btn("outlook", "Outlook"),
                preset_btn("fastmail", "Fastmail"),
                preset_btn("generic", "Custom"),
            ]
            .spacing(6),
            row![
                text_input("Email address...", &self.wizard_email)
                    .on_input(Message::WizardEmailChanged)
                    .padding(6),
                text_input("App Password / Bearer Token...", &self.wizard_secret)
                    .on_input(Message::WizardSecretChanged)
                    .secure(true)
                    .padding(6),
            ]
            .spacing(8),
        ]
        .spacing(8);

        if self.wizard_provider == "jmap" {
            col = col.push(
                text_input("HTTPS JMAP Session URL...", &self.wizard_jmap_url)
                    .on_input(Message::WizardJmapUrlChanged)
                    .padding(6),
            );
        }

        col = col.push(
            row![
                Space::with_width(Length::Fill),
                button(text("Save Account (Encrypted)").size(11.5))
                    .padding([5, 12])
                    .style(move |_, _| btn_style(p.accent, p.text_on_accent, p.accent, p.r_md))
                    .on_press(Message::SaveWizardAccount),
            ]
            .align_y(Alignment::Center),
        );

        container(col)
            .padding(12)
            .width(Length::Fill)
            .style(move |_| panel_style(p.raised, p.border_subtle, 0.0, p.text_primary))
            .into()
    }

    fn view_inbox_workspace(&self, p: &IcedPalette) -> Element<'_, Message> {
        row![
            self.view_sidebar(p),
            self.view_message_list(p),
            self.view_reader(p),
        ]
        .height(Length::Fill)
        .width(Length::Fill)
        .into()
    }

    fn view_sidebar(&self, p: &IcedPalette) -> Element<'_, Message> {
        let p = *p;
        let mut col = column![
            row![
                text("ACCOUNTS").size(11).color(p.text_tertiary),
                Space::with_width(Length::Fill),
                button(text("+ Account").size(10.5))
                    .padding([3, 6])
                    .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_sm))
                    .on_press(Message::ToggleWizard),
                button(text("Sync").size(10.5))
                    .padding([3, 6])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_primary, p.border_subtle, p.r_sm))
                    .on_press(Message::TriggerSyncActive),
                button(text("Sync All").size(10.5))
                    .padding([3, 6])
                    .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_sm))
                    .on_press(Message::TriggerSyncAll),
            ]
            .spacing(4)
            .align_y(Alignment::Center),
        ]
        .spacing(6);

        let all_active = self.active_account_id.is_none();
        col = col.push(
            button(text("All Accounts").size(12))
                .width(Length::Fill)
                .padding([6, 8])
                .style(move |_, _| {
                    btn_style(
                        if all_active { p.selected } else { p.sidebar },
                        if all_active { p.accent } else { p.text_primary },
                        p.border_subtle,
                        p.r_md,
                    )
                })
                .on_press(Message::SelectAccount(None)),
        );

        for (idx, acct) in self.accounts.iter().enumerate() {
            let active = self.active_account_id.as_deref() == Some(acct.id.as_str());
            let aid = acct.id.clone();
            let dot_color = p.account_color(idx);
            col = col.push(
                button(
                    row![
                        text("●").size(10).color(dot_color),
                        text(acct.label.clone()).size(12),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([6, 8])
                .style(move |_, _| {
                    btn_style(
                        if active { p.selected } else { p.sidebar },
                        if active { p.accent } else { p.text_primary },
                        p.border_subtle,
                        p.r_md,
                    )
                })
                .on_press(Message::SelectAccount(Some(aid))),
            );
        }

        col = col.push(horizontal_rule(1));
        col = col.push(text("FOLDERS").size(11).color(p.text_tertiary));

        for folder in &self.folders {
            if let Some(ref aid) = self.active_account_id {
                if &folder.account_id != aid {
                    continue;
                }
            }
            let active = self.active_folder_id == folder.id;
            let fid = folder.id.clone();
            let label = if folder.unread_count > 0 {
                format!("{} ({})", folder.label, folder.unread_count)
            } else {
                folder.label.clone()
            };
            col = col.push(
                button(text(label).size(12))
                    .width(Length::Fill)
                    .padding([5, 8])
                    .style(move |_, _| {
                        btn_style(
                            if active { p.selected } else { p.sidebar },
                            if active { p.accent } else { p.text_primary },
                            p.border_subtle,
                            p.r_md,
                        )
                    })
                    .on_press(Message::SelectFolder(fid)),
            );
        }

        container(scrollable(col).height(Length::Fill))
            .width(Length::Fixed(f32::from(LAYOUT.sidebar_default_width)))
            .height(Length::Fill)
            .padding(10)
            .style(move |_| panel_style(p.sidebar, p.border_subtle, 0.0, p.text_primary))
            .into()
    }

    fn view_message_list(&self, p: &IcedPalette) -> Element<'_, Message> {
        let p = *p;
        let filter_btn = |label: &'static str, f: IcedQuickFilter| {
            let active = self.quick_filter == f;
            button(text(label).size(11))
                .padding([3, 7])
                .style(move |_, _| {
                    btn_style(
                        if active { p.selected } else { p.subtle_fill },
                        if active { p.accent } else { p.text_secondary },
                        if active { p.accent } else { p.border_subtle },
                        p.r_sm,
                    )
                })
                .on_press(Message::SetQuickFilter(f))
        };

        let mut list_col = column![].spacing(6);
        for msg in &self.messages {
            match self.quick_filter {
                IcedQuickFilter::Unread if !msg.unread => continue,
                IcedQuickFilter::Starred if !msg.starred => continue,
                _ => {}
            }
            let selected = msg.id == self.selected_msg_id;
            let mid = msg.id.clone();
            let (badge, _) = scan_badge_display(
                msg.scan_state.unwrap_or(ScanState::Unscanned),
                None,
                None,
            );
            let (bbg, bfg, bbdr) = p.badge_colors(badge.tone);
            let vpad = match self.density {
                MessageDensity::Compact => 6,
                MessageDensity::Comfortable => 9,
                MessageDensity::List => 4,
            };
            list_col = list_col.push(
                button(
                    column![
                        row![
                            text(if msg.unread {
                                format!("● {}", msg.sender_name)
                            } else {
                                msg.sender_name.clone()
                            })
                            .size(12),
                            Space::with_width(Length::Fill),
                            container(text(badge.label).size(10).color(bfg))
                                .padding([2, 6])
                                .style(move |_| panel_style(bbg, bbdr, p.r_pill, bfg)),
                        ]
                        .align_y(Alignment::Center),
                        text(msg.subject.clone()).size(12.5),
                        text(msg.preview.clone()).size(11).color(p.text_secondary),
                    ]
                    .spacing(3),
                )
                .width(Length::Fill)
                .padding([vpad, 10])
                .style(move |_, _| {
                    btn_style(
                        if selected { p.selected } else { p.list },
                        p.text_primary,
                        if selected { p.accent } else { p.border_subtle },
                        p.r_md,
                    )
                })
                .on_press(Message::OpenMail(mid)),
            );
        }

        let header = column![
            text_input("Search SQLCipher FTS5...", &self.search_query)
                .on_input(Message::SearchChanged)
                .padding(6),
            row![
                filter_btn("All", IcedQuickFilter::All),
                filter_btn("Unread", IcedQuickFilter::Unread),
                filter_btn("Starred", IcedQuickFilter::Starred),
                Space::with_width(Length::Fill),
                button(text("Density").size(11))
                    .padding([3, 7])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_secondary, p.border_subtle, p.r_sm))
                    .on_press(Message::CycleDensity),
            ]
            .spacing(4)
            .align_y(Alignment::Center),
        ]
        .spacing(6);

        container(
            column![header, horizontal_rule(1), scrollable(list_col).height(Length::Fill)]
                .spacing(8),
        )
        .width(Length::Fixed(f32::from(LAYOUT.list_default_width)))
        .height(Length::Fill)
        .padding(10)
        .style(move |_| panel_style(p.list, p.border_subtle, 0.0, p.text_primary))
        .into()
    }

    fn view_reader(&self, p: &IcedPalette) -> Element<'_, Message> {
        let p = *p;
        let Some(msg) = self.current_message() else {
            return container(text("Select a message").size(14).color(p.text_secondary))
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .into();
        };

        let remote_count = self
            .latest_render
            .as_ref()
            .map(|r| r.stage1.remote_resource_count)
            .unwrap_or(0);
        let remote_locked = self.vault.enterprise_policy().lock_remote_content_blocked;

        let mut toolbar = row![
            button(text(if self.prefer_plain_text { "View: Plain Text" } else { "View: Auto (RGBA8)" }).size(11))
                .padding([4, 8])
                .style(move |_, _| btn_style(p.subtle_fill, p.text_primary, p.border_subtle, p.r_md))
                .on_press(Message::TogglePlainText),
            button(text("Decrypt / Verify").size(11))
                .padding([4, 8])
                .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_md))
                .on_press(Message::DecryptSelected),
            button(text("Mark Spam").size(11))
                .padding([4, 8])
                .style(move |_, _| btn_style(p.subtle_fill, p.status_warning, p.border_subtle, p.r_md))
                .on_press(Message::MarkSpam(true)),
            button(text("Not Spam").size(11))
                .padding([4, 8])
                .style(move |_, _| btn_style(p.subtle_fill, p.status_success, p.border_subtle, p.r_md))
                .on_press(Message::MarkSpam(false)),
            button(text("Find (Ctrl+F)").size(11))
                .padding([4, 8])
                .style(move |_, _| {
                    btn_style(
                        if self.find_open { p.selected } else { p.subtle_fill },
                        if self.find_open { p.accent } else { p.text_primary },
                        if self.find_open { p.accent } else { p.border_subtle },
                        p.r_md,
                    )
                })
                .on_press(Message::ToggleFindBar),
        ]
        .spacing(6);

        if remote_count > 0 {
            if remote_locked {
                let (wbg, wfg, wbdr) = p.badge_colors(BadgeTone::Warning);
                toolbar = toolbar.push(
                    container(text(format!("Remote Locked by Policy ({remote_count})")).size(11).color(wfg))
                        .padding([4, 8])
                        .style(move |_| panel_style(wbg, wbdr, p.r_md, wfg)),
                );
            } else {
                toolbar = toolbar.push(
                    button(text(format!("Load Remote Once ({remote_count})")).size(11))
                        .padding([4, 8])
                        .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_md))
                        .on_press(Message::LoadRemoteOnce),
                );
            }
        }

        let auth_ok = msg.spf_pass && msg.dkim_pass && msg.dmarc_pass;
        let (tbg, tfg, tbdr) = p.badge_colors(if auth_ok {
            BadgeTone::Success
        } else {
            BadgeTone::Warning
        });
        let trust_strip = container(
            row![
                text(format!(
                    "Trust Strip · SPF: {} · DKIM: {} · DMARC: {}",
                    if msg.spf_pass { "PASS" } else { "NONE" },
                    if msg.dkim_pass { "PASS" } else { "NONE" },
                    if msg.dmarc_pass { "PASS" } else { "NONE" },
                ))
                .size(11)
                .color(tfg),
            ]
            .spacing(8),
        )
        .padding([4, 8])
        .style(move |_| panel_style(tbg, tbdr, p.r_sm, tfg));

        let mut content = column![
            toolbar,
            horizontal_rule(1),
            text(msg.subject.clone()).size(17),
            text(format!("From: {} <{}>", msg.sender_name, msg.sender_address))
                .size(12)
                .color(p.text_secondary),
            trust_strip,
        ]
        .spacing(8);

        if self.find_open {
            let match_cnt = self
                .latest_render
                .as_ref()
                .map(|r| count_find_matches_in_text(&r.stage1.plain_text, &self.find_query))
                .unwrap_or(0);
            content = content.push(
                container(
                    row![
                        text_input("Find in page (zero-reraster)...", &self.find_query)
                            .on_input(Message::FindQueryChanged)
                            .padding(5),
                        text(format!("{match_cnt} match(es)"))
                            .size(11)
                            .color(p.text_secondary),
                        button(text("Close").size(11))
                            .padding([4, 8])
                            .style(move |_, _| btn_style(p.subtle_fill, p.text_secondary, p.border_subtle, p.r_sm))
                            .on_press(Message::DismissOverlays),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding(6)
                .width(Length::Fill)
                .style(move |_| panel_style(p.raised, p.border_subtle, p.r_md, p.text_primary)),
            );
        }

        if let Some(ref target) = self.confirm_link_target {
            let insp = inspect_outbound_link(&target.href, &target.display_text);
            let (lbg, lfg, lbdr) = p.badge_colors(if !insp.allowed {
                BadgeTone::Danger
            } else if insp.had_userinfo_spoof || insp.text_host_mismatch || insp.is_punycode {
                BadgeTone::Warning
            } else {
                BadgeTone::Info
            });
            let copy_url = insp
                .safe_open_url
                .clone()
                .unwrap_or_else(|| target.href.clone());
            let mut action_row = row![
                button(text("Copy Safe Link").size(11))
                    .padding([4, 8])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_primary, p.border_subtle, p.r_sm))
                    .on_press(Message::CopyVerifiedLink(copy_url)),
            ]
            .spacing(8);
            if let Some(open_url) = insp.safe_open_url.clone().filter(|_| insp.allowed) {
                action_row = action_row.push(
                    button(text(format!("Open {} Link", insp.scheme)).size(11))
                        .padding([4, 8])
                        .style(move |_, _| btn_style(p.accent, p.text_on_accent, p.accent, p.r_sm))
                        .on_press(Message::ConfirmOpenLink(open_url)),
                );
            }
            action_row = action_row.push(
                button(text("Cancel").size(11))
                    .padding([4, 8])
                    .style(move |_, _| btn_style(p.subtle_fill, p.text_secondary, p.border_subtle, p.r_sm))
                    .on_press(Message::DismissOverlays),
            );
            content = content.push(
                container(
                    column![
                        text("External Link Security Guard (Main Process)").size(12).color(lfg),
                        text(format!(
                            "Scheme: {} · Host: {} · URL: {}",
                            insp.scheme, insp.host_display, insp.safe_display_url
                        ))
                        .size(11)
                        .color(lfg),
                        action_row,
                    ]
                    .spacing(6),
                )
                .padding(10)
                .width(Length::Fill)
                .style(move |_| panel_style(lbg, lbdr, p.r_md, lfg)),
            );
        }

        if let Some(ref sa) = self.spam_assessment {
            let is_spam = sa.verdict == SpamVerdict::Spam;
            let (sbg, sfg, sbdr) = p.badge_colors(if is_spam {
                BadgeTone::Warning
            } else {
                BadgeTone::Neutral
            });
            content = content.push(
                container(
                    text(format!(
                        "Local Spam Score: {:.2} ({:?})",
                        sa.score, sa.verdict
                    ))
                    .size(11)
                    .color(sfg),
                )
                .padding([4, 8])
                .style(move |_| panel_style(sbg, sbdr, p.r_sm, sfg)),
            );
        }

        if let Some(ref dec) = self.decrypted_report {
            let (dbg, dfg, dbdr) = p.badge_colors(BadgeTone::Success);
            content = content.push(
                container(
                    column![
                        text("E2EE Decrypted & Verified").size(12).color(dfg),
                        text(dec.plain_body.clone()).size(12),
                    ]
                    .spacing(4),
                )
                .padding(10)
                .width(Length::Fill)
                .style(move |_| panel_style(dbg, dbdr, p.r_md, p.text_primary)),
            );
        }

        if !self.active_attachments.is_empty() {
            let mut att_row = row![].spacing(8);
            for att in &self.active_attachments {
                let (badge, _) = scan_badge_display(att.scan_state, att.scan_engine.as_deref(), None);
                let (abg, afg, abdr) = p.badge_colors(badge.tone);
                let is_pdf = att.filename.to_ascii_lowercase().ends_with(".pdf")
                    && att.scan_state != ScanState::Infected;
                let mut chip = column![
                    text(format!("{} ({} B)", att.filename, att.size_bytes)).size(11.5),
                    text(badge.label).size(10.5).color(afg),
                ]
                .spacing(2);
                if is_pdf {
                    chip = chip.push(
                        button(text("Sandbox Preview").size(10.5))
                            .padding([3, 6])
                            .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_sm))
                            .on_press(Message::PreviewPdf(Box::new(att.clone()))),
                    );
                }
                att_row = att_row.push(
                    container(chip)
                        .padding(8)
                        .style(move |_| panel_style(abg, abdr, p.r_md, p.text_primary)),
                );
            }
            content = content.push(att_row);
        }

        if let Some(ref pdf) = self.pdf_preview {
            let mut pdf_col = column![
                text(format!(
                    "PDF Preview ({} page(s), {} threat(s) stripped)",
                    pdf.result.page_count,
                    pdf.result.stripped_threats.len()
                ))
                .size(12),
            ]
            .spacing(6);
            if pdf.tiles.is_empty() {
                pdf_col = pdf_col.push(text(pdf.result.extracted_text.clone()).size(11.5));
            } else {
                for tile in &pdf.tiles {
                    let h = image::Handle::from_rgba(
                        tile.meta.width_px,
                        tile.meta.height_px,
                        tile.bytes.clone(),
                    );
                    pdf_col = pdf_col.push(image(h));
                }
            }
            content = content.push(
                container(pdf_col)
                    .padding(10)
                    .width(Length::Fill)
                    .style(move |_| panel_style(p.raised, p.border_subtle, p.r_md, p.text_primary)),
            );
        }

        if let Some(ref res) = self.latest_render {
            let (sbg, sfg, sbdr) = p.badge_colors(if res.sandbox == SandboxStatus::Enforced {
                BadgeTone::Success
            } else {
                BadgeTone::Warning
            });
            content = content.push(
                container(text(format!("Worker: {}", res.sandbox_detail)).size(11).color(sfg))
                    .padding([4, 8])
                    .style(move |_| panel_style(sbg, sbdr, p.r_sm, sfg)),
            );
            if !self.prefer_plain_text && !res.tiles.is_empty() {
                let mut tile_col = column![].spacing(0);
                for tile in &res.tiles {
                    let handle = image::Handle::from_rgba(
                        tile.meta.width_px,
                        tile.meta.height_px,
                        tile.bytes.clone(),
                    );
                    tile_col = tile_col.push(image(handle));
                }
                content = content.push(
                    container(tile_col)
                        .padding(12)
                        .width(Length::Fill)
                        .style(move |_| panel_style(p.paper, p.border_subtle, p.r_md, p.text_primary)),
                );
            } else {
                content = content.push(
                    container(text(res.stage1.plain_text.clone()).size(13))
                        .padding(14)
                        .width(Length::Fill)
                        .style(move |_| panel_style(p.paper, p.border_subtle, p.r_md, p.text_primary)),
                );
            }
            if !res.stage2.links.is_empty() {
                let mut links_row = row![text("Links:").size(11).color(p.text_secondary)].spacing(6);
                for link in res.stage2.links.iter().take(6) {
                    let insp = inspect_outbound_link(&link.href, &link.display_text);
                    let lbl = if insp.host_display.is_empty() {
                        link.href.clone()
                    } else {
                        format!("{} ({})", insp.host_display, insp.scheme)
                    };
                    links_row = links_row.push(
                        button(text(lbl).size(10.5))
                            .padding([3, 7])
                            .style(move |_, _| {
                                btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_pill)
                            })
                            .on_press(Message::RequestOpenLink(link.clone())),
                    );
                }
                content = content.push(links_row);
            }
        }

        scrollable(container(content).padding(16).width(Length::Fill))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_composer(&self, p: &IcedPalette) -> Element<'_, Message> {
        let p = *p;
        let prot_label = match self.compose_protection {
            OutboundProtectionMode::None => "Encrypt: Off",
            OutboundProtectionMode::PgpMime => "PGP/MIME + RFC 9788",
            OutboundProtectionMode::Smime => "S/MIME 4.0 + RFC 9788",
        };
        container(
            column![
                row![
                    text("Compose Encrypted Message").size(15),
                    Space::with_width(Length::Fill),
                    button(text(if self.compose_markdown { "Mode: Markdown" } else { "Mode: PlainText" }).size(11.5))
                        .padding([5, 10])
                        .style(move |_, _| btn_style(p.subtle_fill, p.text_primary, p.border_subtle, p.r_md))
                        .on_press(Message::ToggleComposeMarkdown),
                    button(text(prot_label).size(11.5))
                        .padding([5, 10])
                        .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_md))
                        .on_press(Message::CycleComposeProtection),
                    button(text("Send").size(12))
                        .padding([6, 14])
                        .style(move |_, _| btn_style(p.accent, p.text_on_accent, p.accent, p.r_md))
                        .on_press(Message::SendCompose),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text_input("To (comma-separated)...", &self.compose_to)
                    .on_input(Message::ComposeToChanged)
                    .padding(8),
                text_input("Subject...", &self.compose_subject)
                    .on_input(Message::ComposeSubjectChanged)
                    .padding(8),
                text_input("Message body...", &self.compose_body)
                    .on_input(Message::ComposeBodyChanged)
                    .padding(10),
            ]
            .spacing(10),
        )
        .padding(18)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_security_center(&self, p: &IcedPalette) -> Element<'_, Message> {
        let p = *p;
        let tab_btn = |label: &'static str, t: IcedSecurityTab| {
            let active = self.security_tab == t;
            button(text(label).size(11.5))
                .padding([5, 10])
                .style(move |_, _| {
                    btn_style(
                        if active { p.selected } else { p.subtle_fill },
                        if active { p.accent } else { p.text_primary },
                        if active { p.accent } else { p.border_subtle },
                        p.r_md,
                    )
                })
                .on_press(Message::SwitchSecurityTab(t))
        };

        let mut col = column![
            row![
                tab_btn("Quarantine", IcedSecurityTab::Quarantine),
                tab_btn("Outbound Ledger", IcedSecurityTab::Ledger),
                tab_btn("Remote Whitelist", IcedSecurityTab::Whitelist),
                tab_btn("Engines & Policy", IcedSecurityTab::Engines),
                tab_btn("Keys, Certs & Spam", IcedSecurityTab::Keys),
            ]
            .spacing(8),
            horizontal_rule(1),
        ]
        .spacing(10);

        match self.security_tab {
            IcedSecurityTab::Quarantine => {
                if self.quarantine_entries.is_empty() {
                    col = col.push(text("No quarantined payloads.").size(12).color(p.text_secondary));
                } else {
                    for q in &self.quarantine_entries {
                        let aid = q.attachment_id.clone();
                        col = col.push(
                            row![
                                text(format!(
                                    "{} — {}",
                                    q.filename,
                                    q.threat_name.as_deref().unwrap_or("Unknown Threat")
                                ))
                                .size(12),
                                Space::with_width(Length::Fill),
                                button(text("Delete").size(11))
                                    .padding([4, 8])
                                    .style(move |_, _| btn_style(p.subtle_fill, p.status_danger, p.border_subtle, p.r_sm))
                                    .on_press(Message::DeleteQuarantine(aid)),
                            ]
                            .align_y(Alignment::Center),
                        );
                    }
                }
            }
            IcedSecurityTab::Ledger => {
                col = col.push(
                    button(text("Clear Ledger").size(11))
                        .padding([4, 8])
                        .style(move |_, _| btn_style(p.subtle_fill, p.text_secondary, p.border_subtle, p.r_sm))
                        .on_press(Message::ClearLedger),
                );
                for entry in &self.ledger_entries {
                    col = col.push(
                        text(format!(
                            "[{}] {} · {} ({} B)",
                            if entry.allowed { "ALLOWED" } else { "BLOCKED" },
                            entry.target_host,
                            entry.reason,
                            entry.bytes_sent
                        ))
                        .size(11.5),
                    );
                }
            }
            IcedSecurityTab::Whitelist => {
                for rule in &self.whitelist_rules {
                    let rid = rule.id.clone();
                    col = col.push(
                        row![
                            text(format!("{} -> {}", rule.sender_key, rule.resource_origin)).size(12),
                            Space::with_width(Length::Fill),
                            button(text("Revoke").size(11))
                                .padding([4, 8])
                                .style(move |_, _| btn_style(p.subtle_fill, p.status_danger, p.border_subtle, p.r_sm))
                                .on_press(Message::RevokeWhitelist(rid)),
                        ]
                        .align_y(Alignment::Center),
                    );
                }
            }
            IcedSecurityTab::Engines => {
                let pol = self.vault.enterprise_policy();
                col = col.push(
                    row![
                        button(text("Re-Probe").size(11.5))
                            .padding([5, 10])
                            .style(move |_, _| btn_style(p.subtle_fill, p.text_primary, p.border_subtle, p.r_md))
                            .on_press(Message::RefreshSecurityEngines),
                        button(text("Run EICAR Self-Test").size(11.5))
                            .padding([5, 10])
                            .style(move |_, _| btn_style(p.accent, p.text_on_accent, p.accent, p.r_md))
                            .on_press(Message::RunEicarSelfTest),
                        button(text("Export Compliance Audit (JSON)").size(11.5))
                            .padding([5, 10])
                            .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_md))
                            .on_press(Message::ExportComplianceAudit),
                    ]
                    .spacing(8),
                );
                col = col.push(
                    text(format!(
                        "AV: {} ({}) · Sandbox: {} ({:?})",
                        self.engine_status.engine_name,
                        self.engine_status.detail,
                        self.sandbox_audit.platform,
                        self.sandbox_audit.overall_status
                    ))
                    .size(12),
                );
                col = col.push(
                    text(format!(
                        "Enterprise Policy: {} · Remote Locked: {} · Forensic Forbidden: {} · E2EE Domains: {}",
                        if pol.is_active() { "Enforced" } else { "Personal Defaults" },
                        pol.lock_remote_content_blocked,
                        pol.forbid_forensic_quarantine_export,
                        if pol.require_e2ee_for_domains.is_empty() {
                            "none".to_owned()
                        } else {
                            pol.require_e2ee_for_domains.join(", ")
                        }
                    ))
                    .size(12)
                    .color(p.text_secondary),
                );
            }
            IcedSecurityTab::Keys => {
                col = col.push(
                    row![
                        button(text("Generate OpenPGP Key").size(11.5))
                            .padding([5, 10])
                            .style(move |_, _| btn_style(p.accent, p.text_on_accent, p.accent, p.r_md))
                            .on_press(Message::GeneratePgpKey),
                        button(text("Generate S/MIME 4.0 Cert").size(11.5))
                            .padding([5, 10])
                            .style(move |_, _| btn_style(p.subtle_fill, p.accent, p.border_subtle, p.r_md))
                            .on_press(Message::GenerateSmimeCert),
                        button(text("Reset Spam Model").size(11.5))
                            .padding([5, 10])
                            .style(move |_, _| btn_style(p.subtle_fill, p.status_warning, p.border_subtle, p.r_md))
                            .on_press(Message::ResetSpamModel),
                    ]
                    .spacing(8),
                );
                col = col.push(
                    text(format!(
                        "OpenPGP keys: {} · S/MIME certs: {} · Spam docs: {} / Ham docs: {} (vocab {})",
                        self.pgp_keys.len(),
                        self.smime_certs.len(),
                        self.spam_stats.total_spam_docs,
                        self.spam_stats.total_ham_docs,
                        self.spam_stats.vocab_size
                    ))
                    .size(12),
                );
            }
        }

        scrollable(container(col).padding(18).width(Length::Fill))
            .height(Length::Fill)
            .into()
    }
}

pub(crate) fn shortcut_message_for_key(key: &Key, modifiers: Modifiers) -> Option<Message> {
    if let Key::Named(named) = key {
        return match named {
            Named::Escape => Some(Message::DismissOverlays),
            Named::PageDown => Some(Message::StepMailSelection(1)),
            Named::PageUp => Some(Message::StepMailSelection(-1)),
            Named::ArrowDown if modifiers.alt() => Some(Message::StepMailSelection(1)),
            Named::ArrowUp if modifiers.alt() => Some(Message::StepMailSelection(-1)),
            _ => None,
        };
    }
    if !modifiers.command() {
        return None;
    }
    match key.as_ref() {
        Key::Character("n") | Key::Character("N") => Some(Message::SwitchTab(IcedTab::Compose)),
        Key::Character("r") | Key::Character("R") if modifiers.shift() => {
            Some(Message::TriggerSyncAll)
        }
        Key::Character("r") | Key::Character("R") => Some(Message::TriggerSyncActive),
        Key::Character("f") | Key::Character("F") => Some(Message::ToggleFindBar),
        _ => None,
    }
}

pub(crate) fn count_find_matches_in_text(haystack: &str, needle: &str) -> usize {
    let q = needle.trim().to_ascii_lowercase();
    if q.is_empty() {
        return 0;
    }
    haystack.to_ascii_lowercase().match_indices(&q).count()
}

fn open_verified_external_url(safe_url: &str) -> Result<(), String> {
    mail_platform::open_external_url_safe(safe_url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcuts_and_zero_reraster_find_count_work() {
        assert!(matches!(
            shortcut_message_for_key(&Key::Character("n".into()), Modifiers::CTRL),
            Some(Message::SwitchTab(IcedTab::Compose))
        ));
        assert!(matches!(
            shortcut_message_for_key(
                &Key::Character("r".into()),
                Modifiers::CTRL | Modifiers::SHIFT
            ),
            Some(Message::TriggerSyncAll)
        ));
        assert!(matches!(
            shortcut_message_for_key(&Key::Character("f".into()), Modifiers::CTRL),
            Some(Message::ToggleFindBar)
        ));
        assert!(matches!(
            shortcut_message_for_key(&Key::Named(Named::Escape), Modifiers::empty()),
            Some(Message::DismissOverlays)
        ));
        assert_eq!(count_find_matches_in_text("Hello Tmail hello", "hello"), 2);
        assert_eq!(count_find_matches_in_text("Hello", " "), 0);
    }
}
