//! V2.9.0 Settings cards & modals:
//! 1) End-to-end encrypted Backup & Restore (Local / S3-Compatible SigV4 / WebDAV)
//! 2) Data Directory management, Opt-in redacted Application Logging (OFF by default),
//!    Safe Cache Clearing, and Two-Tier Data Reset (`Settings Only` / `Factory Reset`).
//!
//! Strictly EN/zh-CN bilingual (`tr(lang, en, zh)`), zero raw hex colors, zero hardcoded radii,
//! and all modal backdrops use `.occlude()` to prevent click-through.

use super::TmailShell;
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, AppContext as _, Context, Div, ElementId, Entity, InteractiveElement, IntoElement,
    MouseButton, ParentElement, PathPromptOptions, SharedString, Stateful,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder as _,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState};
use mail_app_host::backup_manager::{BackupProgress, BackupSecrets};
use mail_app_host::storage_bridge::DataDirOverview;
use mail_core::app_log::LogLevel;
use mail_core::domain::{BackupConfig, BackupScheduleKind, BackupTargetKind};
use mail_core::presentation::{BadgeTone, tr};
use mail_storage::backup_format::BackupSnapshotSummary;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) struct V29BackupStorageState {
    // Backup form inputs
    pub local_dir_input: Entity<InputState>,
    pub s3_endpoint_input: Entity<InputState>,
    pub s3_region_input: Entity<InputState>,
    pub s3_bucket_input: Entity<InputState>,
    pub s3_prefix_input: Entity<InputState>,
    pub s3_access_key_input: Entity<InputState>,
    pub s3_secret_key_input: Entity<InputState>,
    pub webdav_url_input: Entity<InputState>,
    pub webdav_user_input: Entity<InputState>,
    pub webdav_pass_input: Entity<InputState>,
    pub backup_passphrase_input: Entity<InputState>,
    // Pending async path-picker sync values (applied cleanly on next render with Window)
    pub pending_local_dir_sync: Option<String>,
    pub pending_log_dir_sync: Option<String>,
    // Backup runtime state
    pub backup_busy: bool,
    pub backup_progress: Arc<Mutex<BackupProgress>>,
    pub backup_note: Option<(BadgeTone, String)>,
    pub snapshots_modal_open: bool,
    pub snapshots_loading: bool,
    pub snapshots: Vec<BackupSnapshotSummary>,
    pub snapshots_note: Option<(BadgeTone, String)>,
    // Data dir, logging, cache & reset state
    pub data_overview: DataDirOverview,
    pub log_dir_input: Entity<InputState>,
    pub rimg_cache_max_mib_input: Entity<InputState>,
    pub maintenance_busy: bool,
    pub maintenance_note: Option<(BadgeTone, String)>,
    pub cache_also_clear_logs: bool,
    pub reset_settings_confirm_open: bool,
    pub factory_reset_modal_open: bool,
    pub factory_reset_confirm_input: Entity<InputState>,
    pub factory_reset_clear_logs: bool,
    pub factory_reset_reset_custom_dir: bool,
    pub restart_required_banner: Option<String>,
}

impl V29BackupStorageState {
    pub(crate) fn new(
        bk: &BackupConfig,
        rimg_cache_max_mib: u32,
        data_overview: DataDirOverview,
        window: &mut Window,
        cx: &mut Context<TmailShell>,
    ) -> Self {
        let mk = |init: String, ph: &'static str, masked: bool, window: &mut Window, cx: &mut Context<TmailShell>| {
            cx.new(|cx| {
                let mut st = InputState::new(window, cx).placeholder(ph).masked(masked);
                if !init.is_empty() {
                    st.set_value(init, window, cx);
                }
                st
            })
        };
        let local_dir_input = mk(bk.local_dir.clone(), "D:\\TmailBackups / /mnt/backups", false, window, cx);
        let s3_endpoint_input = mk(bk.s3_endpoint.clone(), "https://s3.amazonaws.com", false, window, cx);
        let s3_region_input = mk(bk.s3_region.clone(), "auto / us-east-1", false, window, cx);
        let s3_bucket_input = mk(bk.s3_bucket.clone(), "my-tmail-backups", false, window, cx);
        let s3_prefix_input = mk(bk.s3_prefix.clone(), "tmail-backup", false, window, cx);
        let s3_access_key_input = mk(bk.s3_access_key_id.clone(), "AKIA...", false, window, cx);
        let s3_secret_key_input = mk(String::new(), "Secret Access Key (optional if saved)", true, window, cx);
        let webdav_url_input = mk(bk.webdav_base_url.clone(), "https://dav.example.com/tmail-backup", false, window, cx);
        let webdav_user_input = mk(bk.webdav_username.clone(), "username", false, window, cx);
        let webdav_pass_input = mk(String::new(), "Password or Bearer Token (optional if saved)", true, window, cx);
        let backup_passphrase_input = mk(String::new(), "Min 10 chars (optional if saved)", true, window, cx);
        let log_dir_init = data_overview.log_dir.to_string_lossy().into_owned();
        let log_dir_input = mk(log_dir_init, "Custom log directory", false, window, cx);
        let rimg_cache_max_mib_input = mk(rimg_cache_max_mib.to_string(), "128", false, window, cx);
        let factory_reset_confirm_input = mk(String::new(), "RESET", false, window, cx);

        Self {
            local_dir_input,
            s3_endpoint_input,
            s3_region_input,
            s3_bucket_input,
            s3_prefix_input,
            s3_access_key_input,
            s3_secret_key_input,
            webdav_url_input,
            webdav_user_input,
            webdav_pass_input,
            backup_passphrase_input,
            pending_local_dir_sync: None,
            pending_log_dir_sync: None,
            backup_busy: false,
            backup_progress: Arc::new(Mutex::new(BackupProgress::default())),
            backup_note: None,
            snapshots_modal_open: false,
            snapshots_loading: false,
            snapshots: Vec::new(),
            snapshots_note: None,
            data_overview,
            log_dir_input,
            rimg_cache_max_mib_input,
            maintenance_busy: false,
            maintenance_note: None,
            cache_also_clear_logs: false,
            reset_settings_confirm_open: false,
            factory_reset_modal_open: false,
            factory_reset_confirm_input,
            factory_reset_clear_logs: true,
            factory_reset_reset_custom_dir: false,
            restart_required_banner: None,
        }
    }
}

fn fmt_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

impl TmailShell {
    pub(crate) fn flush_v29_pending_input_syncs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(dir) = self.v29.pending_local_dir_sync.take() {
            self.v29.local_dir_input.update(cx, |st, cx| {
                st.set_value(dir, window, cx);
            });
        }
        if let Some(dir) = self.v29.pending_log_dir_sync.take() {
            self.v29.log_dir_input.update(cx, |st, cx| {
                st.set_value(dir, window, cx);
            });
        }
    }

    pub(crate) fn collect_backup_config_and_secrets(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) -> (BackupConfig, BackupSecrets) {
        let mut cfg = self.settings.backup.clone();
        cfg.local_dir = self.v29.local_dir_input.read(cx).value().trim().to_owned();
        cfg.s3_endpoint = self.v29.s3_endpoint_input.read(cx).value().trim().to_owned();
        cfg.s3_region = {
            let r = self.v29.s3_region_input.read(cx).value().trim().to_owned();
            if r.is_empty() { "auto".to_owned() } else { r }
        };
        cfg.s3_bucket = self.v29.s3_bucket_input.read(cx).value().trim().to_owned();
        cfg.s3_prefix = self.v29.s3_prefix_input.read(cx).value().trim().to_owned();
        cfg.s3_access_key_id = self.v29.s3_access_key_input.read(cx).value().trim().to_owned();
        cfg.webdav_base_url = self.v29.webdav_url_input.read(cx).value().trim().to_owned();
        cfg.webdav_username = self.v29.webdav_user_input.read(cx).value().trim().to_owned();

        let mut secrets = self.vault.load_backup_secrets();
        let entered_pass = self.v29.backup_passphrase_input.read(cx).value().to_string();
        let entered_s3 = self.v29.s3_secret_key_input.read(cx).value().to_string();
        let entered_dav = self.v29.webdav_pass_input.read(cx).value().to_string();
        if !entered_pass.is_empty() {
            secrets.passphrase = entered_pass;
        }
        if !entered_s3.is_empty() {
            secrets.s3_secret_key = entered_s3;
        }
        if !entered_dav.is_empty() {
            secrets.webdav_password = entered_dav;
        }
        let _ = window;
        (cfg, secrets)
    }

    pub(crate) fn save_backup_settings_from_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.settings.language;
        let entered_pass = self.v29.backup_passphrase_input.read(cx).value().to_string();
        let entered_s3 = self.v29.s3_secret_key_input.read(cx).value().to_string();
        let entered_dav = self.v29.webdav_pass_input.read(cx).value().to_string();

        if !entered_pass.is_empty() && entered_pass.chars().count() < 10 {
            self.v29.backup_note = Some((
                BadgeTone::Warning,
                tr(
                    lang,
                    "Backup encryption passphrase must be at least 10 characters.",
                    "备份加密口令至少需要 10 个字符。",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        }

        let (cfg, _secrets) = self.collect_backup_config_and_secrets(Some(window), cx);
        self.settings.backup = cfg;
        self.persist_settings();

        if !entered_pass.is_empty() {
            if let Err(e) = self.vault.save_backup_secret("passphrase", &entered_pass) {
                self.v29.backup_note = Some((BadgeTone::Danger, e));
                cx.notify();
                return;
            }
            self.settings.backup.has_passphrase = true;
            self.v29.backup_passphrase_input.update(cx, |st, cx| {
                st.set_value(String::new(), window, cx);
            });
        }
        if !entered_s3.is_empty() {
            if let Err(e) = self.vault.save_backup_secret("s3_secret_key", &entered_s3) {
                self.v29.backup_note = Some((BadgeTone::Danger, e));
                cx.notify();
                return;
            }
            self.settings.backup.s3_has_secret_key = true;
            self.v29.s3_secret_key_input.update(cx, |st, cx| {
                st.set_value(String::new(), window, cx);
            });
        }
        if !entered_dav.is_empty() {
            if let Err(e) = self.vault.save_backup_secret("webdav_password", &entered_dav) {
                self.v29.backup_note = Some((BadgeTone::Danger, e));
                cx.notify();
                return;
            }
            self.settings.backup.webdav_has_password = true;
            self.v29.webdav_pass_input.update(cx, |st, cx| {
                st.set_value(String::new(), window, cx);
            });
        }
        let msg = tr(
            lang,
            "Backup settings saved (secrets AEAD-encrypted in vault).",
            "备份配置已保存（口令与密钥已使用 AEAD 加密存储）。",
        )
        .to_owned();
        self.v29.backup_note = Some((BadgeTone::Success, msg.clone()));
        self.status_note = msg;
        cx.notify();
    }

    pub(crate) fn clear_backup_secret_slot(&mut self, slot: &'static str, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        match self.vault.save_backup_secret(slot, "") {
            Ok(()) => {
                match slot {
                    "passphrase" => self.settings.backup.has_passphrase = false,
                    "s3_secret_key" => self.settings.backup.s3_has_secret_key = false,
                    "webdav_password" => self.settings.backup.webdav_has_password = false,
                    _ => {}
                }
                self.v29.backup_note = Some((
                    BadgeTone::Neutral,
                    tr(lang, "Saved backup secret cleared.", "已清除保存的备份凭据。").to_owned(),
                ));
            }
            Err(e) => {
                self.v29.backup_note = Some((BadgeTone::Danger, e));
            }
        }
        cx.notify();
    }

    pub(crate) fn browse_backup_local_dir(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select Backup Directory".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let Some(dir) = paths.into_iter().next() else {
                return;
            };
            let dir_s = dir.to_string_lossy().into_owned();
            let _ = this.update(cx, |shell, cx| {
                shell.settings.backup.local_dir = dir_s.clone();
                shell.v29.pending_local_dir_sync = Some(dir_s);
                shell.persist_settings();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn test_backup_connection_async(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.save_backup_settings_from_inputs(window, cx);
        let (cfg, secrets) = self.collect_backup_config_and_secrets(None, cx);
        let lang = self.settings.language;
        self.v29.backup_busy = true;
        self.v29.backup_note = Some((
            BadgeTone::Info,
            tr(lang, "Testing backup target connection...", "正在测试备份目标连通性...").to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.test_backup_connection(&cfg, &secrets) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.backup_busy = false;
                let lang = shell.settings.language;
                match res {
                    Ok(msg) => {
                        shell.v29.backup_note = Some((BadgeTone::Success, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(e) => {
                        let msg = if lang.is_zh() {
                            format!("连接测试失败：{e}")
                        } else {
                            format!("Connection test failed: {e}")
                        };
                        shell.v29.backup_note = Some((BadgeTone::Danger, msg.clone()));
                        shell.status_note = msg;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn run_backup_now_async(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if self.v29.backup_busy {
            return;
        }
        if let Some(win) = window {
            self.save_backup_settings_from_inputs(win, cx);
        }
        let (cfg, secrets) = self.collect_backup_config_and_secrets(None, cx);
        let lang = self.settings.language;
        if secrets.passphrase.trim().chars().count() < 10 {
            self.v29.backup_note = Some((
                BadgeTone::Warning,
                tr(
                    lang,
                    "Enter and save a backup encryption passphrase (>= 10 characters) first.",
                    "请先设置并保存备份加密口令（至少 10 个字符）。",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        }

        self.v29.backup_busy = true;
        let progress = Arc::new(Mutex::new(BackupProgress::default()));
        self.v29.backup_progress = Arc::clone(&progress);
        self.v29.backup_note = Some((
            BadgeTone::Info,
            tr(
                lang,
                "Running encrypted backup in background...",
                "正在后台执行端到端加密备份...",
            )
            .to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        let prog_bg = Arc::clone(&progress);
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.run_backup_now(&cfg, &secrets, prog_bg) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.backup_busy = false;
                shell.settings.backup = shell.vault.load_settings().backup;
                let lang = shell.settings.language;
                match res {
                    Ok(rep) => {
                        let msg = if lang.is_zh() {
                            format!(
                                "备份完成！快照 {} · {} 个文件 · 新上传 {} 块（{}），去重复用 {} 块 · 裁剪 {} 个旧快照 / {} 个孤儿块",
                                rep.snapshot_id,
                                rep.file_count,
                                rep.uploaded_chunks,
                                fmt_size(rep.bytes_uploaded),
                                rep.reused_chunks,
                                rep.pruned_snapshots,
                                rep.orphan_chunks_deleted,
                            )
                        } else {
                            format!(
                                "Backup complete! Snapshot {} · {} file(s) · uploaded {} chunk(s) ({}), reused {} · pruned {} old / {} orphan chunk(s)",
                                rep.snapshot_id,
                                rep.file_count,
                                rep.uploaded_chunks,
                                fmt_size(rep.bytes_uploaded),
                                rep.reused_chunks,
                                rep.pruned_snapshots,
                                rep.orphan_chunks_deleted,
                            )
                        };
                        shell.v29.backup_note = Some((BadgeTone::Success, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(e) => {
                        let msg = if lang.is_zh() {
                            format!("备份失败：{e}")
                        } else {
                            format!("Backup failed: {e}")
                        };
                        shell.v29.backup_note = Some((BadgeTone::Danger, msg.clone()));
                        shell.status_note = msg;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn open_snapshots_modal_and_refresh(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.save_backup_settings_from_inputs(window, cx);
        let (cfg, secrets) = self.collect_backup_config_and_secrets(None, cx);
        let lang = self.settings.language;
        self.v29.snapshots_modal_open = true;
        self.v29.snapshots_loading = true;
        self.v29.snapshots_note = Some((
            BadgeTone::Info,
            tr(lang, "Loading encrypted snapshots...", "正在读取并解密快照列表...").to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.list_backup_snapshots(&cfg, &secrets) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.snapshots_loading = false;
                let lang = shell.settings.language;
                match res {
                    Ok(snaps) => {
                        let count = snaps.len();
                        shell.v29.snapshots = snaps;
                        shell.v29.snapshots_note = Some((
                            BadgeTone::Success,
                            if lang.is_zh() {
                                format!("共找到 {count} 个可用加密快照。")
                            } else {
                                format!("Found {count} encrypted snapshot(s).")
                            },
                        ));
                    }
                    Err(e) => {
                        shell.v29.snapshots.clear();
                        shell.v29.snapshots_note = Some((
                            BadgeTone::Danger,
                            if lang.is_zh() {
                                format!("读取快照失败：{e}")
                            } else {
                                format!("Failed to list snapshots: {e}")
                            },
                        ));
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn verify_snapshot_async(&mut self, storage_key: String, cx: &mut Context<Self>) {
        let (cfg, secrets) = self.collect_backup_config_and_secrets(None, cx);
        let lang = self.settings.language;
        self.v29.snapshots_loading = true;
        self.v29.snapshots_note = Some((
            BadgeTone::Info,
            tr(lang, "Verifying snapshot chunks & AEAD tags...", "正在校验分块完整性与 AEAD 认证标签...").to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.verify_backup_snapshot(&cfg, &secrets, &storage_key) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.snapshots_loading = false;
                let lang = shell.settings.language;
                match res {
                    Ok(rep) => {
                        let ok = rep.missing_chunks == 0 && rep.corrupt_chunks == 0;
                        let msg = if lang.is_zh() {
                            format!(
                                "快照 {} 校验{}：共 {} 块，已检 {} 块，缺失 {}，损坏 {}",
                                rep.snapshot_id,
                                if ok { "通过" } else { "异常" },
                                rep.total_chunks,
                                rep.checked_chunks,
                                rep.missing_chunks,
                                rep.corrupt_chunks,
                            )
                        } else {
                            format!(
                                "Snapshot {} verify {}: {} total, {} checked, {} missing, {} corrupt",
                                rep.snapshot_id,
                                if ok { "PASSED" } else { "FAILED" },
                                rep.total_chunks,
                                rep.checked_chunks,
                                rep.missing_chunks,
                                rep.corrupt_chunks,
                            )
                        };
                        shell.v29.snapshots_note = Some((
                            if ok { BadgeTone::Success } else { BadgeTone::Danger },
                            msg,
                        ));
                    }
                    Err(e) => {
                        shell.v29.snapshots_note = Some((BadgeTone::Danger, e));
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn delete_snapshot_async(&mut self, storage_key: String, cx: &mut Context<Self>) {
        let (cfg, secrets) = self.collect_backup_config_and_secrets(None, cx);
        self.v29.snapshots_loading = true;
        cx.notify();

        let vault = self.vault.clone();
        let key_clone = storage_key.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.delete_backup_snapshot(&cfg, &secrets, &key_clone) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.snapshots_loading = false;
                let lang = shell.settings.language;
                match res {
                    Ok((_, orphans)) => {
                        shell.v29.snapshots.retain(|s| s.storage_key != storage_key);
                        shell.v29.snapshots_note = Some((
                            BadgeTone::Success,
                            if lang.is_zh() {
                                format!("已删除快照并清理 {orphans} 个孤儿分块。")
                            } else {
                                format!("Deleted snapshot and pruned {orphans} orphan chunk(s).")
                            },
                        ));
                    }
                    Err(e) => {
                        shell.v29.snapshots_note = Some((BadgeTone::Danger, e));
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn restore_snapshot_async(&mut self, storage_key: String, cx: &mut Context<Self>) {
        let (cfg, secrets) = self.collect_backup_config_and_secrets(None, cx);
        let lang = self.settings.language;
        let progress = Arc::new(Mutex::new(BackupProgress::default()));
        self.v29.snapshots_loading = true;
        self.v29.snapshots_note = Some((
            BadgeTone::Info,
            tr(
                lang,
                "Downloading, decrypting, and verifying snapshot...",
                "正在后台下载、解密并校验恢复文件...",
            )
            .to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    vault.stage_restore_snapshot(&cfg, &secrets, &storage_key, progress)
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.snapshots_loading = false;
                let lang = shell.settings.language;
                match res {
                    Ok(rep) => {
                        let msg = if lang.is_zh() {
                            format!(
                                "恢复快照 {} 已就绪（{} 个文件，{}），请重启 Tmail 自动激活！",
                                rep.snapshot_id,
                                rep.files_restored,
                                fmt_size(rep.bytes_restored),
                            )
                        } else {
                            format!(
                                "Restore snapshot {} staged ({} files, {}). Restart Tmail to activate!",
                                rep.snapshot_id,
                                rep.files_restored,
                                fmt_size(rep.bytes_restored),
                            )
                        };
                        shell.v29.snapshots_note = Some((BadgeTone::Success, msg.clone()));
                        shell.v29.restart_required_banner = Some(msg.clone());
                        shell.status_note = msg;
                    }
                    Err(e) => {
                        shell.v29.snapshots_note = Some((
                            BadgeTone::Danger,
                            if lang.is_zh() {
                                format!("恢复失败：{e}")
                            } else {
                                format!("Restore failed: {e}")
                            },
                        ));
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn refresh_data_dir_overview(&mut self, cx: &mut Context<Self>) {
        self.refresh_settings_storage_async(cx);
    }

    pub(crate) fn migrate_data_dir_via_dialog(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select New Data Directory".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let Some(target) = paths.into_iter().next() else {
                return;
            };
            let _ = this.update(cx, |shell, cx| {
                let lang = shell.settings.language;
                shell.v29.maintenance_busy = true;
                shell.v29.maintenance_note = Some((
                    BadgeTone::Info,
                    tr(
                        lang,
                        "Checkpointing SQLCipher and migrating data directory...",
                        "正在刷写 SQLCipher WAL 并迁移数据目录...",
                    )
                    .to_owned(),
                ));
                cx.notify();
                let vault = shell.vault.clone();
                cx.spawn(async move |this2, cx2| {
                    let res = cx2
                        .background_executor()
                        .spawn(async move { vault.migrate_data_dir_to(&target, true) })
                        .await;
                    let _ = this2.update(cx2, |shell2, cx2| {
                        shell2.v29.maintenance_busy = false;
                        shell2.v29.data_overview = shell2.vault.data_dir_overview();
                        let lang = shell2.settings.language;
                        match res {
                            Ok(rep) => {
                                let msg = if lang.is_zh() {
                                    format!(
                                        "已迁移 {} 个文件（{}）至 `{}`，重启 Tmail 后生效（原目录暂保留便于回退）。",
                                        rep.files_copied,
                                        fmt_size(rep.bytes_copied),
                                        rep.new_dir.display(),
                                    )
                                } else {
                                    format!(
                                        "Migrated {} file(s) ({}) to `{}`. Restart Tmail to switch (old folder kept as safety copy).",
                                        rep.files_copied,
                                        fmt_size(rep.bytes_copied),
                                        rep.new_dir.display(),
                                    )
                                };
                                shell2.v29.maintenance_note = Some((BadgeTone::Success, msg.clone()));
                                shell2.v29.restart_required_banner = Some(msg);
                            }
                            Err(e) => {
                                shell2.v29.maintenance_note = Some((BadgeTone::Danger, e));
                            }
                        }
                        cx2.notify();
                    });
                })
                .detach();
            });
        })
        .detach();
    }

    pub(crate) fn apply_logging_bootstrap_config(
        &mut self,
        enabled: bool,
        custom_dir: Option<String>,
        level: LogLevel,
        retention_days: u16,
        cx: &mut Context<Self>,
    ) {
        let mut boot = mail_platform::bootstrap::load_bootstrap_config();
        boot.log_enabled = enabled;
        boot.custom_log_dir = custom_dir.filter(|s| !s.trim().is_empty());
        boot.log_level = level.as_str().to_ascii_lowercase();
        boot.log_retention_days = retention_days.max(1);
        let lang = self.settings.language;
        match mail_platform::bootstrap::save_bootstrap_config(&boot) {
            Ok(()) => {
                let log_cfg = mail_platform::bootstrap::to_app_log_config(&boot);
                if let Err(e) = mail_core::app_log::init_or_reconfigure_logger(log_cfg) {
                    self.v29.maintenance_note = Some((BadgeTone::Danger, e));
                } else {
                    self.v29.data_overview = self.vault.data_dir_overview();
                    let msg = if enabled {
                        tr(
                            lang,
                            "Application logging enabled (privacy-redacted, rotating).",
                            "应用日志已开启（自动脱敏 + 滚动清理）。",
                        )
                        .to_owned()
                    } else {
                        tr(
                            lang,
                            "Application logging disabled (file handle closed; zero disk writes).",
                            "应用日志已关闭（已释放文件句柄，不再写盘）。",
                        )
                        .to_owned()
                    };
                    self.v29.maintenance_note = Some((BadgeTone::Success, msg));
                }
            }
            Err(e) => {
                self.v29.maintenance_note = Some((BadgeTone::Danger, e));
            }
        }
        cx.notify();
    }

    pub(crate) fn browse_custom_log_dir(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select Log Directory".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let Some(dir) = paths.into_iter().next() else {
                return;
            };
            let dir_s = dir.to_string_lossy().into_owned();
            let _ = this.update(cx, |shell, cx| {
                shell.v29.pending_log_dir_sync = Some(dir_s.clone());
                let cur = &shell.v29.data_overview;
                shell.apply_logging_bootstrap_config(
                    cur.log_enabled,
                    Some(dir_s),
                    LogLevel::parse_str(&cur.log_level),
                    cur.log_retention_days,
                    cx,
                );
            });
        })
        .detach();
    }

    pub(crate) fn clear_caches_async(&mut self, cx: &mut Context<Self>) {
        if self.v29.maintenance_busy {
            return;
        }
        let clear_logs = self.v29.cache_also_clear_logs;
        let lang = self.settings.language;
        // Release in-memory rendered mail tile cache immediately.
        self.render_cache.clear();
        self.v29.maintenance_busy = true;
        self.v29.maintenance_note = Some((
            BadgeTone::Info,
            tr(lang, "Clearing caches and reclaiming space...", "正在清理缓存并回收数据库碎片...").to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.clear_caches_now(clear_logs) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.maintenance_busy = false;
                shell.v29.data_overview = shell.vault.data_dir_overview();
                shell.storage_stats = shell.vault.blob_storage_stats();
                let lang = shell.settings.language;
                match res {
                    Ok(rep) => {
                        let msg = if lang.is_zh() {
                            format!(
                                "缓存清理完成！释放 {}（临时文件 {} 个、孤儿块 {} 个、远图 {} 张、日志 {} 个）。邮件与账户完好无损。",
                                fmt_size(rep.total_bytes_freed()),
                                rep.tmp_files_removed,
                                rep.orphan_blobs_removed,
                                rep.remote_images_removed,
                                rep.log_files_removed,
                            )
                        } else {
                            format!(
                                "Caches cleared! Freed {} ({} temp, {} orphan blobs, {} remote images, {} logs). Mail & accounts untouched.",
                                fmt_size(rep.total_bytes_freed()),
                                rep.tmp_files_removed,
                                rep.orphan_blobs_removed,
                                rep.remote_images_removed,
                                rep.log_files_removed,
                            )
                        };
                        shell.v29.maintenance_note = Some((BadgeTone::Success, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(e) => {
                        shell.v29.maintenance_note = Some((BadgeTone::Danger, e));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn apply_remote_image_cache_quota(
        &mut self,
        max_mib_override: Option<u32>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let parsed = max_mib_override.or_else(|| {
            self.v29
                .rimg_cache_max_mib_input
                .read(cx)
                .value()
                .trim()
                .parse::<u32>()
                .ok()
        });
        let Some(raw_mib) = parsed else {
            self.v29.maintenance_note = Some((
                BadgeTone::Warning,
                tr(
                    self.settings.language,
                    "Please enter a valid number in MiB (16 - 10240).",
                    "请输入有效的容量数值（MiB，范围 16 - 10240）。",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        };
        let clamped = raw_mib.clamp(
            mail_app_host::storage_bridge::MIN_REMOTE_IMAGE_CACHE_MIB,
            mail_app_host::storage_bridge::MAX_REMOTE_IMAGE_CACHE_MIB,
        );
        self.v29.rimg_cache_max_mib_input.update(cx, |st, cx| {
            st.set_value(clamped.to_string(), window, cx);
        });
        self.settings.remote_image_cache_max_mib = clamped;
        let _ = self.vault.save_settings(&self.settings);
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let trimmed = cx
                .background_executor()
                .spawn(async move { vault.enforce_remote_image_cache_quota(clamped) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.data_overview = shell.vault.data_dir_overview();
                let lang = shell.settings.language;
                shell.v29.maintenance_note = Some(match trimmed {
                    Ok((evicted, freed)) if evicted > 0 => (
                        BadgeTone::Success,
                        if lang.is_zh() {
                            format!(
                                "远图缓存桶上限已设为 {clamped} MiB，并按 LRU 淘汰 {evicted} 张旧图（释放 {}）。",
                                fmt_size(freed)
                            )
                        } else {
                            format!(
                                "Remote image bucket cap set to {clamped} MiB; LRU evicted {evicted} image(s) (freed {}).",
                                fmt_size(freed)
                            )
                        },
                    ),
                    Ok(_) => (
                        BadgeTone::Success,
                        if lang.is_zh() {
                            format!("远图缓存桶上限已更新为 {clamped} MiB。")
                        } else {
                            format!("Remote image bucket cap updated to {clamped} MiB.")
                        },
                    ),
                    Err(e) => (BadgeTone::Danger, e),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn clear_remote_image_bucket_async(&mut self, cx: &mut Context<Self>) {
        if self.v29.maintenance_busy {
            return;
        }
        self.v29.maintenance_busy = true;
        self.cached_remote_image_urls.clear();
        self.render_cache.clear();
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.clear_remote_image_cache_all() })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.v29.maintenance_busy = false;
                shell.v29.data_overview = shell.vault.data_dir_overview();
                let lang = shell.settings.language;
                shell.v29.maintenance_note = Some(match res {
                    Ok((n, b)) => (
                        BadgeTone::Success,
                        if lang.is_zh() {
                            format!("已清空独立远图缓存桶：{n} 张图片（释放 {}）。", fmt_size(b))
                        } else {
                            format!(
                                "Cleared remote image bucket: {n} image(s) (freed {}).",
                                fmt_size(b)
                            )
                        },
                    ),
                    Err(e) => (BadgeTone::Danger, e),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn export_redacted_logs_via_dialog(&mut self, cx: &mut Context<Self>) {
        let log_dir = self.v29.data_overview.log_dir.clone();
        let bytes = mail_core::app_log::collect_redacted_diagnostics(&log_dir, 4 * 1024 * 1024);
        self.prompt_save_bytes(
            "tmail-diagnostics-redacted.log".to_owned(),
            bytes,
            tr(self.settings.language, "redacted logs", "脱敏日志"),
            cx,
        );
    }

    pub(crate) fn start_backup_schedule_watcher(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(300))
                    .await;
                let mut should_run = false;
                let alive = this.update(cx, |shell, _| {
                    let bk = &shell.settings.backup;
                    if !bk.enabled || shell.v29.backup_busy {
                        return;
                    }
                    let Some(interval_ms) = bk.schedule.interval_ms() else {
                        return;
                    };
                    if !bk.has_passphrase {
                        return;
                    }
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    let last = bk.last_backup_at_ms.unwrap_or(0);
                    if now_ms.saturating_sub(last) >= interval_ms {
                        should_run = true;
                    }
                });
                if alive.is_err() {
                    break;
                }
                if should_run {
                    let _ = this.update(cx, |shell, cx| {
                        shell.run_backup_now_async(None, cx);
                    });
                }
            }
        })
        .detach();
    }

    pub(crate) fn render_v29_backup_and_data_dir_cards(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.settings.language;
        let bk = &self.settings.backup;
        let ov = &self.v29.data_overview;

        let card = |title: &str, body: Div| {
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
                        .text_size(p.sp(13.0))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(p.text_primary)
                        .child(title.to_owned()),
                )
                .child(body)
        };

        let chip = |id: ElementId, label: String, active: bool| {
            div()
                .id(id)
                .px(p.sp(9.0))
                .py(p.sp(4.0))
                .rounded(p.r_sm)
                .bg(if active { p.selected } else { p.subtle_fill })
                .border_1()
                .border_color(if active { p.accent } else { p.border_subtle })
                .text_size(p.sp(11.5))
                .text_color(if active { p.accent } else { p.text_primary })
                .cursor_pointer()
                .child(label)
        };

        let field = |label: &str, input: &Entity<InputState>| {
            div()
                .flex()
                .flex_col()
                .gap(p.sp(4.0))
                .child(
                    div()
                        .text_size(p.sp(11.0))
                        .text_color(p.text_secondary)
                        .child(label.to_owned()),
                )
                .child(Input::new(input).small())
        };

        // ------------------------------------------------------------------
        // Card 1: Encrypted Backup & Restore (Local / S3 / WebDAV)
        // ------------------------------------------------------------------
        let mut bk_body = div()
            .flex()
            .flex_col()
            .gap(p.sp(9.0))
            .child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "End-to-end encrypted TMBK1 deduplicated backup (ChaCha20-Poly1305 + Argon2id-wrapped vault key). Cloud providers never see emails, subjects, or filenames.",
                        "端到端加密 TMBK1 去重分块备份（ChaCha20-Poly1305 + Argon2id 封装主密钥）。云端无法看到邮件正文、标题或任何文件名，换机/重装凭备份口令即可完整恢复。",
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
                            SharedString::from("bk-tgt-local").into(),
                            tr(lang, "Local Directory", "本地目录").to_owned(),
                            bk.target_kind == BackupTargetKind::Local,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.target_kind = BackupTargetKind::Local;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-tgt-s3").into(),
                            tr(lang, "S3-Compatible Storage", "S3 兼容存储").to_owned(),
                            bk.target_kind == BackupTargetKind::S3,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.target_kind = BackupTargetKind::S3;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-tgt-dav").into(),
                            "WebDAV".to_owned(),
                            bk.target_kind == BackupTargetKind::WebDav,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.target_kind = BackupTargetKind::WebDav;
                            this.persist_settings();
                            cx.notify();
                        })),
                    ),
            );

        match bk.target_kind {
            BackupTargetKind::Local => {
                bk_body = bk_body.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(p.sp(6.0))
                        .child(field(
                            tr(lang, "Local Backup Directory", "本地备份目录路径"),
                            &self.v29.local_dir_input,
                        ))
                        .child(
                            div().flex().child(
                                chip(
                                    SharedString::from("bk-local-browse").into(),
                                    tr(lang, "Browse Directory…", "选择目录…").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.browse_backup_local_dir(cx);
                                })),
                            ),
                        ),
                );
            }
            BackupTargetKind::S3 => {
                bk_body = bk_body
                    .child(field(
                        tr(lang, "S3 Endpoint URL (HTTPS required)", "S3 Endpoint 地址（公网强制 HTTPS）"),
                        &self.v29.s3_endpoint_input,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(8.0))
                            .child(div().flex_1().child(field(
                                tr(lang, "Region", "区域 (Region)"),
                                &self.v29.s3_region_input,
                            )))
                            .child(div().flex_1().child(field(
                                tr(lang, "Bucket", "存储桶 (Bucket)"),
                                &self.v29.s3_bucket_input,
                            )))
                            .child(div().flex_1().child(field(
                                tr(lang, "Prefix", "对象前缀 (Prefix)"),
                                &self.v29.s3_prefix_input,
                            ))),
                    )
                    .child(field(
                        "Access Key ID",
                        &self.v29.s3_access_key_input,
                    ))
                    .child(field(
                        if bk.s3_has_secret_key {
                            tr(lang, "Secret Access Key (Saved · enter to replace)", "Secret Access Key（已加密保存 · 留空保持不变）")
                        } else {
                            tr(lang, "Secret Access Key", "Secret Access Key")
                        },
                        &self.v29.s3_secret_key_input,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(6.0))
                            .child(
                                chip(
                                    SharedString::from("bk-s3-path-style").into(),
                                    if bk.s3_force_path_style {
                                        tr(lang, "Path-Style: ON (MinIO/R2)", "Path-Style: 开（兼容 MinIO/R2）").to_owned()
                                    } else {
                                        tr(lang, "Path-Style: OFF (Virtual-Host)", "Path-Style: 关（虚拟主机）").to_owned()
                                    },
                                    bk.s3_force_path_style,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.settings.backup.s3_force_path_style =
                                        !this.settings.backup.s3_force_path_style;
                                    this.persist_settings();
                                    cx.notify();
                                })),
                            )
                            .child(
                                chip(
                                    SharedString::from("bk-s3-lan-http").into(),
                                    if bk.s3_allow_lan_http {
                                        tr(lang, "Allow LAN HTTP: ON", "允许局域网 HTTP: 开").to_owned()
                                    } else {
                                        tr(lang, "Allow LAN HTTP: OFF", "允许局域网 HTTP: 关").to_owned()
                                    },
                                    bk.s3_allow_lan_http,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.settings.backup.s3_allow_lan_http =
                                        !this.settings.backup.s3_allow_lan_http;
                                    this.persist_settings();
                                    cx.notify();
                                })),
                            )
                            .when(bk.s3_has_secret_key, |d| {
                                d.child(
                                    chip(
                                        SharedString::from("bk-s3-clear-secret").into(),
                                        tr(lang, "Clear Secret Key", "清除 Secret Key").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.clear_backup_secret_slot("s3_secret_key", cx);
                                    })),
                                )
                            }),
                    );
            }
            BackupTargetKind::WebDav => {
                bk_body = bk_body
                    .child(field(
                        tr(lang, "WebDAV Server URL (HTTPS required)", "WebDAV 服务器地址（公网强制 HTTPS）"),
                        &self.v29.webdav_url_input,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(6.0))
                            .child(
                                chip(
                                    SharedString::from("bk-dav-basic").into(),
                                    tr(lang, "Basic Auth", "Basic 认证").to_owned(),
                                    !bk.webdav_bearer_auth,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.settings.backup.webdav_bearer_auth = false;
                                    this.persist_settings();
                                    cx.notify();
                                })),
                            )
                            .child(
                                chip(
                                    SharedString::from("bk-dav-bearer").into(),
                                    "Bearer Token".to_owned(),
                                    bk.webdav_bearer_auth,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.settings.backup.webdav_bearer_auth = true;
                                    this.persist_settings();
                                    cx.notify();
                                })),
                            )
                            .child(
                                chip(
                                    SharedString::from("bk-dav-lan-http").into(),
                                    if bk.webdav_allow_lan_http {
                                        tr(lang, "Allow LAN HTTP: ON", "允许局域网 HTTP: 开").to_owned()
                                    } else {
                                        tr(lang, "Allow LAN HTTP: OFF", "允许局域网 HTTP: 关").to_owned()
                                    },
                                    bk.webdav_allow_lan_http,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.settings.backup.webdav_allow_lan_http =
                                        !this.settings.backup.webdav_allow_lan_http;
                                    this.persist_settings();
                                    cx.notify();
                                })),
                            ),
                    )
                    .when(!bk.webdav_bearer_auth, |d| {
                        d.child(field(
                            tr(lang, "Username", "用户名"),
                            &self.v29.webdav_user_input,
                        ))
                    })
                    .child(field(
                        if bk.webdav_has_password {
                            tr(lang, "Password / Token (Saved · enter to replace)", "密码 / Token（已加密保存 · 留空保持不变）")
                        } else {
                            tr(lang, "Password / App Password / Token", "密码 / 应用专用密码 / Token")
                        },
                        &self.v29.webdav_pass_input,
                    ))
                    .when(bk.webdav_has_password, |d| {
                        d.child(
                            div().flex().child(
                                chip(
                                    SharedString::from("bk-dav-clear-pw").into(),
                                    tr(lang, "Clear WebDAV Password", "清除 WebDAV 密码").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.clear_backup_secret_slot("webdav_password", cx);
                                })),
                            ),
                        )
                    });
            }
        }

        // Encryption passphrase & policy
        bk_body = bk_body
            .child(field(
                if bk.has_passphrase {
                    tr(lang, "Backup Encryption Passphrase (Saved · min 10 chars)", "备份加密口令（已加密保存 · 留空保持不变，至少 10 字符）")
                } else {
                    tr(lang, "Backup Encryption Passphrase (Required · min 10 chars)", "备份加密口令（必填 · 至少 10 字符，遗忘无法解密）")
                },
                &self.v29.backup_passphrase_input,
            ))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_secondary)
                            .child(tr(lang, "Schedule:", "自动计划：")),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-sched-manual").into(),
                            tr(lang, "Manual Only", "仅手动").to_owned(),
                            bk.schedule == BackupScheduleKind::ManualOnly,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.schedule = BackupScheduleKind::ManualOnly;
                            this.settings.backup.enabled = false;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-sched-daily").into(),
                            tr(lang, "Daily", "每日").to_owned(),
                            bk.schedule == BackupScheduleKind::Daily,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.schedule = BackupScheduleKind::Daily;
                            this.settings.backup.enabled = true;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-sched-3d").into(),
                            tr(lang, "Every 3 Days", "每 3 天").to_owned(),
                            bk.schedule == BackupScheduleKind::EveryThreeDays,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.schedule = BackupScheduleKind::EveryThreeDays;
                            this.settings.backup.enabled = true;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-sched-weekly").into(),
                            tr(lang, "Weekly", "每周").to_owned(),
                            bk.schedule == BackupScheduleKind::Weekly,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.schedule = BackupScheduleKind::Weekly;
                            this.settings.backup.enabled = true;
                            this.persist_settings();
                            cx.notify();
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
                            .text_color(p.text_secondary)
                            .child(tr(lang, "Keep snapshots:", "保留快照数：")),
                    )
                    .children([3u16, 7, 14, 30].into_iter().map(|n| {
                        chip(
                            SharedString::from(format!("bk-keep-{n}")).into(),
                            format!("{n}"),
                            bk.retention_count == n,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.settings.backup.retention_count = n;
                            this.persist_settings();
                            cx.notify();
                        }))
                    }))
                    .child(
                        chip(
                            SharedString::from("bk-inc-quarantine").into(),
                            if bk.include_quarantine {
                                tr(lang, "Include Quarantine: ON", "包含隔离区: 开").to_owned()
                            } else {
                                tr(lang, "Include Quarantine: OFF (Safe)", "包含隔离区: 关（推荐）").to_owned()
                            },
                            bk.include_quarantine,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.backup.include_quarantine =
                                !this.settings.backup.include_quarantine;
                            this.persist_settings();
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        chip(
                            SharedString::from("bk-save-cfg").into(),
                            tr(lang, "Save Config", "保存配置").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.save_backup_settings_from_inputs(win, cx);
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-test-conn").into(),
                            tr(lang, "Test Connection", "测试连接").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.test_backup_connection_async(win, cx);
                        })),
                    )
                    .child(
                        div()
                            .id("bk-run-now")
                            .px(p.sp(10.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_sm)
                            .bg(p.accent)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_on_accent)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, win, cx| {
                                this.run_backup_now_async(Some(win), cx);
                            }))
                            .child(if self.v29.backup_busy {
                                tr(lang, "Backing Up…", "备份中…")
                            } else {
                                tr(lang, "Backup Now", "立即备份")
                            }),
                    )
                    .child(
                        chip(
                            SharedString::from("bk-open-snapshots").into(),
                            tr(lang, "Snapshots & Restore…", "查看快照与恢复…").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.open_snapshots_modal_and_refresh(win, cx);
                        })),
                    ),
            );

        if let Some(last) = &bk.last_backup_status {
            bk_body = bk_body.child(
                div()
                    .text_size(p.sp(11.0))
                    .text_color(p.text_tertiary)
                    .child(format!(
                        "{}: {last}",
                        tr(lang, "Last backup", "上次备份状态")
                    )),
            );
        }
        if let Some((tone, msg)) = &self.v29.backup_note {
            let (bg, fg, bdr) = p.badge_colors(*tone);
            bk_body = bk_body.child(
                div()
                    .p(p.sp(8.0))
                    .rounded(p.r_sm)
                    .bg(bg)
                    .border_1()
                    .border_color(bdr)
                    .text_size(p.sp(11.0))
                    .text_color(fg)
                    .child(msg.clone()),
            );
        }

        // ------------------------------------------------------------------
        // Card 2: Data Directory, Logging (default OFF), Clear Cache, Reset
        // ------------------------------------------------------------------
        let (danger_bg, danger_fg, danger_bdr) = p.badge_colors(BadgeTone::Danger);
        let cur_log_level = LogLevel::parse_str(&ov.log_level);

        let mut dir_body = div()
            .flex()
            .flex_col()
            .gap(p.sp(10.0))
            .when_some(self.v29.restart_required_banner.clone(), |d, note| {
                let (bg, fg, bdr) = p.badge_colors(BadgeTone::Warning);
                d.child(
                    div()
                        .p(p.sp(8.0))
                        .rounded(p.r_sm)
                        .bg(bg)
                        .border_1()
                        .border_color(bdr)
                        .text_size(p.sp(11.5))
                        .text_color(fg)
                        .child(note),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(p.sp(4.0))
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(p.text_primary)
                            .child(format!(
                                "{} ({})",
                                tr(lang, "Application Data Directory", "应用数据目录"),
                                if ov.is_custom_dir {
                                    tr(lang, "Custom", "自定义")
                                } else {
                                    tr(lang, "Default", "默认")
                                }
                            )),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_secondary)
                            .child(ov.data_dir.to_string_lossy().into_owned()),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_tertiary)
                            .child(if lang.is_zh() {
                                format!(
                                    "主库 {} · 小对象库 {} · 大文件 {} · 隔离区 {} · 临时缓存 {}",
                                    fmt_size(ov.main_db_bytes),
                                    fmt_size(ov.account_blob_db_bytes),
                                    fmt_size(ov.large_blob_bytes),
                                    fmt_size(ov.quarantine_bytes),
                                    fmt_size(ov.tmp_cache_bytes),
                                )
                            } else {
                                format!(
                                    "Main DB {} · Small-Blob DBs {} · Large Files {} · Quarantine {} · Temp {}",
                                    fmt_size(ov.main_db_bytes),
                                    fmt_size(ov.account_blob_db_bytes),
                                    fmt_size(ov.large_blob_bytes),
                                    fmt_size(ov.quarantine_bytes),
                                    fmt_size(ov.tmp_cache_bytes),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(6.0))
                            .child(
                                chip(
                                    SharedString::from("dd-open-dir").into(),
                                    tr(lang, "Open Folder", "打开目录").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let dir = this.v29.data_overview.data_dir.clone();
                                    if let Err(e) = mail_platform::bootstrap::open_folder_in_file_manager(&dir) {
                                        this.v29.maintenance_note = Some((BadgeTone::Danger, e));
                                    }
                                    cx.notify();
                                })),
                            )
                            .child(
                                chip(
                                    SharedString::from("dd-migrate-dir").into(),
                                    tr(lang, "Change & Migrate…", "更改并迁移目录…").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.migrate_data_dir_via_dialog(cx);
                                })),
                            )
                            .when(ov.is_custom_dir, |d| {
                                d.child(
                                    chip(
                                        SharedString::from("dd-reset-dir").into(),
                                        tr(lang, "Restore Default Dir", "恢复默认目录").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        match this.vault.reset_custom_data_dir() {
                                            Ok(def) => {
                                                let msg = if this.settings.language.is_zh() {
                                                    format!("已恢复默认数据目录（{}），重启 Tmail 后生效。", def.display())
                                                } else {
                                                    format!("Default data dir restored ({}). Restart Tmail to apply.", def.display())
                                                };
                                                this.v29.maintenance_note = Some((BadgeTone::Success, msg.clone()));
                                                this.v29.restart_required_banner = Some(msg);
                                                this.v29.data_overview = this.vault.data_dir_overview();
                                            }
                                            Err(e) => {
                                                this.v29.maintenance_note = Some((BadgeTone::Danger, e));
                                            }
                                        }
                                        cx.notify();
                                    })),
                                )
                            })
                            .child(
                                chip(
                                    SharedString::from("dd-refresh-stats").into(),
                                    tr(lang, "Refresh Usage", "刷新占用").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.refresh_data_dir_overview(cx);
                                })),
                            ),
                    ),
            )
            // Application Logging (default OFF)
            .child(
                div()
                    .pt(p.sp(8.0))
                    .border_t_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(p.text_primary)
                            .child(tr(
                                lang,
                                "Application Logging (Disabled by Default)",
                                "应用日志（默认关闭，零落盘）",
                            )),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_secondary)
                            .child(tr(
                                lang,
                                "Logs automatically redact passwords, tokens, and email addresses, and rotate at 10 MiB.",
                                "日志自动脱敏密码、Token 与邮箱地址，单文件 10 MiB 自动滚动清理。",
                            )),
                    )
                    .child(
                        div().flex().flex_wrap().gap(p.sp(6.0)).child(
                            chip(
                                SharedString::from("dd-log-toggle").into(),
                                if ov.log_enabled {
                                    tr(lang, "Logging: ON", "日志开关: 开").to_owned()
                                } else {
                                    tr(lang, "Logging: OFF (Default)", "日志开关: 关（默认）").to_owned()
                                },
                                ov.log_enabled,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                let cur = &this.v29.data_overview;
                                let dir = this.v29.log_dir_input.read(cx).value().trim().to_owned();
                                let next_on = !cur.log_enabled;
                                let lvl = LogLevel::parse_str(&cur.log_level);
                                let ret = cur.log_retention_days;
                                this.apply_logging_bootstrap_config(
                                    next_on,
                                    (!dir.is_empty()).then_some(dir),
                                    lvl,
                                    ret,
                                    cx,
                                );
                            })),
                        ),
                    )
                    .when(ov.log_enabled, |d| {
                        d.child(field(
                            tr(lang, "Log Directory", "日志存放目录"),
                            &self.v29.log_dir_input,
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(p.sp(6.0))
                                .child(
                                    div()
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_secondary)
                                        .child(tr(lang, "Level:", "级别：")),
                                )
                                .children(
                                    [LogLevel::Error, LogLevel::Warn, LogLevel::Info, LogLevel::Debug]
                                        .into_iter()
                                        .map(|lvl| {
                                            chip(
                                                SharedString::from(format!("dd-log-lvl-{}", lvl.as_str())).into(),
                                                lvl.as_str().to_owned(),
                                                cur_log_level == lvl,
                                            )
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                let dir = this.v29.log_dir_input.read(cx).value().trim().to_owned();
                                                let ret = this.v29.data_overview.log_retention_days;
                                                this.apply_logging_bootstrap_config(
                                                    true,
                                                    (!dir.is_empty()).then_some(dir),
                                                    lvl,
                                                    ret,
                                                    cx,
                                                );
                                            }))
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_secondary)
                                        .child(tr(lang, "Retain days:", "保留天数：")),
                                )
                                .children([3u16, 7, 14, 30].into_iter().map(|days| {
                                    chip(
                                        SharedString::from(format!("dd-log-ret-{days}")).into(),
                                        format!("{days}d"),
                                        ov.log_retention_days == days,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let dir = this.v29.log_dir_input.read(cx).value().trim().to_owned();
                                        let lvl = LogLevel::parse_str(&this.v29.data_overview.log_level);
                                        this.apply_logging_bootstrap_config(
                                            true,
                                            (!dir.is_empty()).then_some(dir),
                                            lvl,
                                            days,
                                            cx,
                                        );
                                    }))
                                })),
                        )
                        .child(
                            div()
                                .text_size(p.sp(11.0))
                                .text_color(p.text_tertiary)
                                .child(if lang.is_zh() {
                                    format!("当前日志：{} 个文件（{}）", ov.log_file_count, fmt_size(ov.log_total_bytes))
                                } else {
                                    format!("Current logs: {} file(s) ({})", ov.log_file_count, fmt_size(ov.log_total_bytes))
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(p.sp(6.0))
                                .child(
                                    chip(
                                        SharedString::from("dd-log-browse").into(),
                                        tr(lang, "Browse Log Dir…", "选择日志目录…").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.browse_custom_log_dir(cx);
                                    })),
                                )
                                .child(
                                    chip(
                                        SharedString::from("dd-log-open").into(),
                                        tr(lang, "Open Log Folder", "打开日志目录").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let dir = this.v29.data_overview.log_dir.clone();
                                        if let Err(e) = mail_platform::bootstrap::open_folder_in_file_manager(&dir) {
                                            this.v29.maintenance_note = Some((BadgeTone::Danger, e));
                                        }
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    chip(
                                        SharedString::from("dd-log-clear").into(),
                                        tr(lang, "Clear Logs", "清空日志").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let dir = this.v29.data_overview.log_dir.clone();
                                        let (n, b) = mail_core::app_log::clear_log_files(&dir);
                                        this.v29.data_overview = this.vault.data_dir_overview();
                                        this.v29.maintenance_note = Some((
                                            BadgeTone::Success,
                                            if this.settings.language.is_zh() {
                                                format!("已清空 {n} 个日志文件（释放 {}）。", fmt_size(b))
                                            } else {
                                                format!("Cleared {n} log file(s) (freed {}).", fmt_size(b))
                                            },
                                        ));
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    chip(
                                        SharedString::from("dd-log-export").into(),
                                        tr(lang, "Export Redacted Logs…", "导出脱敏诊断日志…").to_owned(),
                                        false,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.export_redacted_logs_via_dialog(cx);
                                    })),
                                ),
                        )
                    }),
            )
            // Dedicated Encrypted Remote Image Cache Bucket
            .child(
                div()
                    .pt(p.sp(8.0))
                    .border_t_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(p.text_primary)
                            .child(tr(
                                lang,
                                "Remote Image Cache Bucket (Dedicated & Encrypted)",
                                "独立加密远图缓存桶（绑定邮件，删信删图）",
                            )),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_secondary)
                            .child(tr(
                                lang,
                                "Stores only images you explicitly loaded in an isolated SQLCipher bucket (`remote_image_cache/`), excluded from backups. Re-opening reads offline with zero egress; deleting a message or account removes its cached images immediately.",
                                "仅将您主动加载的远图写入独立 SQLCipher 加密桶（`remote_image_cache/`，不进入备份）。再次阅读离线直显、零外联；永久删除邮件/清空废纸篓/删除账户时同步删除绑定图片。",
                            )),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_tertiary)
                            .child(if lang.is_zh() {
                                format!(
                                    "当前占用：{} 张图片（绑定 {} 封邮件）· {} / {} MiB",
                                    ov.remote_image_cache_count,
                                    ov.remote_image_cache_messages,
                                    fmt_size(ov.remote_image_cache_bytes),
                                    self.settings.remote_image_cache_max_mib
                                )
                            } else {
                                format!(
                                    "Usage: {} image(s) ({} message(s)) · {} / {} MiB",
                                    ov.remote_image_cache_count,
                                    ov.remote_image_cache_messages,
                                    fmt_size(ov.remote_image_cache_bytes),
                                    self.settings.remote_image_cache_max_mib
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(p.sp(6.0))
                            .child(
                                chip(
                                    SharedString::from("rimg-cache-toggle").into(),
                                    if self.settings.cache_loaded_remote_images {
                                        tr(lang, "Cache Loaded Images: ON", "远图加密缓存: 开").to_owned()
                                    } else {
                                        tr(lang, "Cache Loaded Images: OFF", "远图加密缓存: 关").to_owned()
                                    },
                                    self.settings.cache_loaded_remote_images,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.settings.cache_loaded_remote_images =
                                        !this.settings.cache_loaded_remote_images;
                                    let _ = this.vault.save_settings(&this.settings);
                                    cx.notify();
                                })),
                            )
                            .child(
                                div()
                                    .w(p.sp(84.0))
                                    .child(Input::new(&self.v29.rimg_cache_max_mib_input).small()),
                            )
                            .child(
                                div()
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_secondary)
                                    .child("MiB"),
                            )
                            .child(
                                chip(
                                    SharedString::from("rimg-cache-apply").into(),
                                    tr(lang, "Apply Quota", "应用容量").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.apply_remote_image_cache_quota(None, window, cx);
                                })),
                            )
                            .child(
                                chip(
                                    SharedString::from("rimg-cache-clear").into(),
                                    tr(lang, "Clear Bucket", "清空远图缓存桶").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.clear_remote_image_bucket_async(cx);
                                })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(p.sp(6.0))
                            .children([64u32, 128, 256, 512, 1024].into_iter().map(|mib| {
                                let active = self.settings.remote_image_cache_max_mib == mib;
                                chip(
                                    SharedString::from(format!("rimg-preset-{mib}")).into(),
                                    format!("{mib} MiB"),
                                    active,
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.apply_remote_image_cache_quota(Some(mib), window, cx);
                                }))
                            })),
                    ),
            )
            // Clear Cache
            .child(
                div()
                    .pt(p.sp(8.0))
                    .border_t_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(p.text_primary)
                            .child(tr(lang, "Clear Cache", "清除缓存")),
                    )
                    .child(
                        div()
                            .text_size(p.sp(11.0))
                            .text_color(p.text_secondary)
                            .child(tr(
                                lang,
                                "Safely frees render tile cache, temp files, orphan blobs, and WAL slack without deleting emails, accounts, or settings.",
                                "安全释放内存渲染瓦片缓存、临时文件、孤儿块与 WAL 碎片空间，绝不会删除邮件、账户或设置。",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(p.sp(8.0))
                            .child(
                                chip(
                                    SharedString::from("dd-cache-logs").into(),
                                    if self.v29.cache_also_clear_logs {
                                        tr(lang, "Also Clear Logs: ON", "同时清空日志: 开").to_owned()
                                    } else {
                                        tr(lang, "Also Clear Logs: OFF", "同时清空日志: 关").to_owned()
                                    },
                                    self.v29.cache_also_clear_logs,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.v29.cache_also_clear_logs = !this.v29.cache_also_clear_logs;
                                    cx.notify();
                                })),
                            )
                            .child(
                                chip(
                                    SharedString::from("dd-clear-cache-now").into(),
                                    if self.v29.maintenance_busy {
                                        tr(lang, "Clearing…", "清理中…").to_owned()
                                    } else {
                                        tr(lang, "Clear Cache Now", "立即清除缓存").to_owned()
                                    },
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.clear_caches_async(cx);
                                })),
                            ),
                    ),
            )
            // Danger Zone: Reset Data
            .child(
                div()
                    .p(p.sp(10.0))
                    .rounded(p.r_md)
                    .bg(danger_bg)
                    .border_1()
                    .border_color(danger_bdr)
                    .flex()
                    .flex_col()
                    .gap(p.sp(6.0))
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(danger_fg)
                            .child(tr(lang, "Reset Data (Danger Zone)", "重置数据（危险操作区）")),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(8.0))
                            .child(
                                chip(
                                    SharedString::from("dd-reset-settings-open").into(),
                                    tr(lang, "Reset Settings Only…", "仅重置应用设置…").to_owned(),
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.v29.reset_settings_confirm_open = true;
                                    cx.notify();
                                })),
                            )
                            .child(
                                div()
                                    .id("dd-factory-reset-open")
                                    .px(p.sp(10.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_sm)
                                    .bg(p.status_danger)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.v29.factory_reset_modal_open = true;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Factory Reset All Data…", "彻底重置所有数据…")),
                            ),
                    ),
            );

        if let Some((tone, msg)) = &self.v29.maintenance_note {
            let (bg, fg, bdr) = p.badge_colors(*tone);
            dir_body = dir_body.child(
                div()
                    .p(p.sp(8.0))
                    .rounded(p.r_sm)
                    .bg(bg)
                    .border_1()
                    .border_color(bdr)
                    .text_size(p.sp(11.0))
                    .text_color(fg)
                    .child(msg.clone()),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap(p.sp(14.0))
            .child(card(
                tr(
                    lang,
                    "Data Backup & Restore (Local / S3 / WebDAV)",
                    "数据备份与恢复（本地 / S3 / WebDAV）",
                ),
                bk_body,
            ))
            .child(card(
                tr(
                    lang,
                    "Data Directory, Logging & Maintenance",
                    "数据目录、日志与维护",
                ),
                dir_body,
            ))
            .into_any_element()
    }

    pub(crate) fn render_backup_snapshots_modal(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        let mut list = div()
            .id("bk-snap-scroll-list")
            .flex()
            .flex_col()
            .gap(p.sp(6.0))
            .max_h(p.sp(320.0))
            .overflow_y_scroll();
        if self.v29.snapshots.is_empty() {
            list = list.child(
                div()
                    .py(p.sp(16.0))
                    .text_size(p.sp(12.0))
                    .text_color(p.text_tertiary)
                    .child(tr(
                        lang,
                        "No encrypted snapshots found in this repository.",
                        "当前仓库中暂无加密快照。",
                    )),
            );
        } else {
            for (idx, snap) in self.v29.snapshots.iter().enumerate() {
                let key_v = snap.storage_key.clone();
                let key_r = snap.storage_key.clone();
                let key_d = snap.storage_key.clone();
                list = list.child(
                    div()
                        .p(p.sp(10.0))
                        .rounded(p.r_md)
                        .bg(p.subtle_fill)
                        .border_1()
                        .border_color(p.border_subtle)
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(p.sp(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(p.sp(2.0))
                                .child(
                                    div()
                                        .text_size(p.sp(12.0))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(p.text_primary)
                                        .child(format!(
                                            "{} · v{} ({})",
                                            snap.snapshot_id, snap.app_version, snap.host_os
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_secondary)
                                        .child(format!(
                                            "{} accts · {} files · {}",
                                            snap.account_count,
                                            snap.file_count,
                                            fmt_size(snap.total_plain_bytes),
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(p.sp(6.0))
                                .child(
                                    div()
                                        .id(("snap-verify", idx))
                                        .px(p.sp(8.0))
                                        .py(p.sp(4.0))
                                        .rounded(p.r_sm)
                                        .bg(p.raised)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.verify_snapshot_async(key_v.clone(), cx);
                                        }))
                                        .child(tr(lang, "Verify", "校验")),
                                )
                                .child(
                                    div()
                                        .id(("snap-restore", idx))
                                        .px(p.sp(8.0))
                                        .py(p.sp(4.0))
                                        .rounded(p.r_sm)
                                        .bg(p.accent)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.text_on_accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.restore_snapshot_async(key_r.clone(), cx);
                                        }))
                                        .child(tr(lang, "Restore", "恢复")),
                                )
                                .child(
                                    div()
                                        .id(("snap-del", idx))
                                        .px(p.sp(8.0))
                                        .py(p.sp(4.0))
                                        .rounded(p.r_sm)
                                        .bg(p.raised)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(p.sp(11.0))
                                        .text_color(p.status_danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.delete_snapshot_async(key_d.clone(), cx);
                                        }))
                                        .child(tr(lang, "Delete", "删除")),
                                ),
                        ),
                );
            }
        }

        div()
            .id("bk-snapshots-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.42))
            .p(p.sp(24.0))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.v29.snapshots_modal_open = false;
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("bk-snapshots-modal")
                    .occlude()
                    .w(p.sp(600.0))
                    .max_w_full()
                    .p(p.sp(16.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(p.sp(14.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(p.text_primary)
                                    .child(tr(lang, "Encrypted Backup Snapshots", "加密备份快照列表")),
                            )
                            .child(
                                div()
                                    .id("bk-snap-close")
                                    .px(p.sp(8.0))
                                    .py(p.sp(3.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.v29.snapshots_modal_open = false;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Close", "关闭")),
                            ),
                    )
                    .when_some(self.v29.snapshots_note.clone(), |d, (tone, msg)| {
                        let (bg, fg, bdr) = p.badge_colors(tone);
                        d.child(
                            div()
                                .p(p.sp(8.0))
                                .rounded(p.r_sm)
                                .bg(bg)
                                .border_1()
                                .border_color(bdr)
                                .text_size(p.sp(11.0))
                                .text_color(fg)
                                .child(msg),
                        )
                    })
                    .child(list),
            )
    }

    pub(crate) fn render_reset_settings_modal(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        div()
            .id("reset-settings-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.42))
            .p(p.sp(24.0))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.v29.reset_settings_confirm_open = false;
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("reset-settings-modal")
                    .occlude()
                    .w(p.sp(440.0))
                    .max_w_full()
                    .p(p.sp(16.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(p.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(p.sp(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .text_size(p.sp(14.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child(tr(lang, "Reset Application Settings?", "确认重置应用设置？")),
                    )
                    .child(
                        div()
                            .text_size(p.sp(12.0))
                            .text_color(p.text_secondary)
                            .child(tr(
                                lang,
                                "All accounts, emails, contacts, calendar events, and tasks will be preserved. Only appearance, proxy, DNS, and backup settings will revert to defaults.",
                                "所有账户、邮件、联系人、日历与待办都会完整保留；仅界面、代理、DNS、备份等偏好恢复默认值。",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .id("btn-reset-set-cancel")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.v29.reset_settings_confirm_open = false;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Cancel", "取消")),
                            )
                            .child(
                                div()
                                    .id("btn-reset-set-confirm")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_sm)
                                    .bg(p.accent)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_on_accent)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.v29.reset_settings_confirm_open = false;
                                        match this.vault.reset_settings_only() {
                                            Ok(def) => {
                                                this.settings = def;
                                                this.v29.maintenance_note = Some((
                                                    BadgeTone::Success,
                                                    tr(
                                                        this.settings.language,
                                                        "Application settings reset to defaults.",
                                                        "应用设置已恢复默认值。",
                                                    )
                                                    .to_owned(),
                                                ));
                                            }
                                            Err(e) => {
                                                this.v29.maintenance_note =
                                                    Some((BadgeTone::Danger, e));
                                            }
                                        }
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Reset Settings", "确认重置设置")),
                            ),
                    ),
            )
    }

    pub(crate) fn render_factory_reset_modal(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lang = self.settings.language;
        let (danger_bg, danger_fg, danger_bdr) = p.badge_colors(BadgeTone::Danger);
        let typed = self.v29.factory_reset_confirm_input.read(cx).value().trim().to_owned();
        let confirmed = typed == "RESET";

        div()
            .id("factory-reset-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.48))
            .p(p.sp(24.0))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.v29.factory_reset_modal_open = false;
                cx.stop_propagation();
                cx.notify();
            }))
            .child(
                div()
                    .id("factory-reset-modal")
                    .occlude()
                    .w(p.sp(480.0))
                    .max_w_full()
                    .p(p.sp(16.0))
                    .rounded(p.r_xl)
                    .bg(p.raised)
                    .border_1()
                    .border_color(danger_bdr)
                    .flex()
                    .flex_col()
                    .gap(p.sp(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .text_size(p.sp(14.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(danger_fg)
                            .child(tr(lang, "Factory Reset All Local Data", "彻底重置所有本地数据")),
                    )
                    .child(
                        div()
                            .p(p.sp(8.0))
                            .rounded(p.r_sm)
                            .bg(danger_bg)
                            .text_size(p.sp(11.5))
                            .text_color(danger_fg)
                            .child(tr(
                                lang,
                                "This irreversibly deletes ALL local encrypted emails, accounts, keys, contacts, calendar events, and tasks on next launch. Make sure you have a verified backup first!",
                                "下次启动时将永久清空本地全部加密邮件、账户、密钥、联系人、日历与待办。操作不可逆，请务必先完成并校验备份！",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(p.sp(6.0))
                            .child(
                                div()
                                    .id("fr-clear-logs")
                                    .px(p.sp(8.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_sm)
                                    .bg(if self.v29.factory_reset_clear_logs { p.selected } else { p.subtle_fill })
                                    .border_1()
                                    .border_color(if self.v29.factory_reset_clear_logs { p.accent } else { p.border_subtle })
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.v29.factory_reset_clear_logs = !this.v29.factory_reset_clear_logs;
                                        cx.notify();
                                    }))
                                    .child(if self.v29.factory_reset_clear_logs {
                                        tr(lang, "Also Delete Logs: ON", "同时删除日志: 开")
                                    } else {
                                        tr(lang, "Also Delete Logs: OFF", "同时删除日志: 关")
                                    }),
                            )
                            .child(
                                div()
                                    .id("fr-reset-dir")
                                    .px(p.sp(8.0))
                                    .py(p.sp(4.0))
                                    .rounded(p.r_sm)
                                    .bg(if self.v29.factory_reset_reset_custom_dir { p.selected } else { p.subtle_fill })
                                    .border_1()
                                    .border_color(if self.v29.factory_reset_reset_custom_dir { p.accent } else { p.border_subtle })
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.v29.factory_reset_reset_custom_dir = !this.v29.factory_reset_reset_custom_dir;
                                        cx.notify();
                                    }))
                                    .child(if self.v29.factory_reset_reset_custom_dir {
                                        tr(lang, "Reset Data Dir to Default: ON", "同时恢复默认数据目录: 开")
                                    } else {
                                        tr(lang, "Reset Data Dir to Default: OFF", "同时恢复默认数据目录: 关")
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(p.sp(4.0))
                            .child(
                                div()
                                    .text_size(p.sp(11.0))
                                    .text_color(p.text_secondary)
                                    .child(tr(lang, "Type RESET to confirm:", "请输入 RESET 以确认：")),
                            )
                            .child(Input::new(&self.v29.factory_reset_confirm_input).small()),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(p.sp(8.0))
                            .child(
                                div()
                                    .id("btn-fr-cancel")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(p.sp(11.5))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.v29.factory_reset_modal_open = false;
                                        cx.notify();
                                    }))
                                    .child(tr(lang, "Cancel", "取消")),
                            )
                            .child(
                                div()
                                    .id("btn-fr-confirm")
                                    .px(p.sp(10.0))
                                    .py(p.sp(5.0))
                                    .rounded(p.r_sm)
                                    .bg(if confirmed { p.status_danger } else { p.subtle_fill })
                                    .text_size(p.sp(11.5))
                                    .text_color(if confirmed { p.text_on_accent } else { p.text_tertiary })
                                    .when(confirmed, |d| {
                                        d.cursor_pointer().on_click(cx.listener(|this, _, _, cx| {
                                            match this.vault.schedule_factory_reset(
                                                this.v29.factory_reset_clear_logs,
                                                this.v29.factory_reset_reset_custom_dir,
                                            ) {
                                                Ok(()) => {
                                                    cx.quit();
                                                }
                                                Err(e) => {
                                                    this.v29.factory_reset_modal_open = false;
                                                    this.v29.maintenance_note =
                                                        Some((BadgeTone::Danger, e));
                                                    cx.notify();
                                                }
                                            }
                                        }))
                                    })
                                    .child(tr(lang, "Reset & Quit", "确认重置并退出")),
                            ),
                    ),
            )
    }
}
