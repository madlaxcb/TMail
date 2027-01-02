//! V2.5 Settings cards: Global HTTP/SOCKS5 Proxy (with bypass whitelist & encrypted password),
//! Custom / DoT / DoH Encrypted DNS resolver, and optional custom local CLI AV scanner path.
//! All UI strings are strictly EN/zh-CN bilingual; zero raw hex colors or hardcoded radii.

use super::TmailShell;
use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Div, ElementId, InteractiveElement, IntoElement, ParentElement,
    PathPromptOptions, SharedString, StatefulInteractiveElement, Styled, Window, div,
    prelude::FluentBuilder as _,
};
use gpui_component::Sizable as _;
use gpui_component::input::Input;
use mail_core::domain::{DnsMode, ProxyMode};
use mail_core::presentation::{BadgeTone, tr};
use mail_protocol::network::NetworkTransportConfig;

fn split_list_entries(raw: &str) -> Vec<String> {
    raw.split([',', ';', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

impl TmailShell {
    pub(crate) fn save_proxy_settings_from_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let host = self.proxy_host_input.read(cx).value().trim().to_owned();
        let port_raw = self.proxy_port_input.read(cx).value().trim().to_owned();
        let port = port_raw.parse::<u16>().unwrap_or(self.settings.proxy.port).max(1);
        let username = {
            let u = self.proxy_user_input.read(cx).value().trim().to_owned();
            if u.is_empty() { None } else { Some(u) }
        };
        let bypass_raw = self.proxy_bypass_input.read(cx).value().to_string();
        let password_entered = self.proxy_pass_input.read(cx).value().to_string();

        self.settings.proxy.host = host;
        self.settings.proxy.port = port;
        self.settings.proxy.username = username;
        self.settings.proxy.bypass_list = split_list_entries(&bypass_raw);
        self.persist_settings();

        if !password_entered.is_empty() {
            if let Err(e) = self.vault.save_proxy_password(&password_entered) {
                self.proxy_test_note = Some((BadgeTone::Danger, e));
                cx.notify();
                return;
            }
            self.settings.proxy.has_password = true;
            self.proxy_pass_input.update(cx, |st, cx| {
                st.set_value(String::new(), window, cx);
            });
        }
        let lang = self.settings.language;
        let msg = tr(
            lang,
            "Proxy settings saved (password AEAD-encrypted in vault).",
            "代理设置已保存（密码已使用 AEAD 加密存储）。",
        )
        .to_owned();
        self.proxy_test_note = Some((BadgeTone::Success, msg.clone()));
        self.status_note = msg;
        cx.notify();
    }

    pub(crate) fn clear_proxy_password_now(&mut self, cx: &mut Context<Self>) {
        if let Err(e) = self.vault.save_proxy_password("") {
            self.proxy_test_note = Some((BadgeTone::Danger, e));
        } else {
            self.settings.proxy.has_password = false;
            let lang = self.settings.language;
            self.proxy_test_note = Some((
                BadgeTone::Neutral,
                tr(lang, "Saved proxy password cleared.", "已清除保存的代理密码。").to_owned(),
            ));
        }
        cx.notify();
    }

    pub(crate) fn test_proxy_from_inputs(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.save_proxy_settings_from_inputs(window, cx);
        let cfg: NetworkTransportConfig = self.vault.load_network_transport_config();
        let lang = self.settings.language;
        self.proxy_test_note = Some((
            BadgeTone::Info,
            tr(lang, "Testing proxy connectivity...", "正在测试代理连通性...").to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { vault.test_proxy_now(Some(cfg)) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                let lang = shell.settings.language;
                match result {
                    Ok(ms) => {
                        let msg = if lang.is_zh() {
                            format!("代理连通正常（经由代理连接 cloudflare.com:443，耗时 {ms} ms）")
                        } else {
                            format!("Proxy OK (tunnel to cloudflare.com:443 in {ms} ms)")
                        };
                        shell.proxy_test_note = Some((BadgeTone::Success, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(e) => {
                        let msg = if lang.is_zh() {
                            format!("代理测试失败：{e}")
                        } else {
                            format!("Proxy test failed: {e}")
                        };
                        shell.proxy_test_note = Some((BadgeTone::Danger, msg.clone()));
                        shell.status_note = msg;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn save_dns_settings_from_inputs(&mut self, cx: &mut Context<Self>) {
        let servers_raw = self.dns_servers_input.read(cx).value().to_string();
        let dot_sni_raw = self.dns_dot_sni_input.read(cx).value().trim().to_owned();
        let bootstrap_raw = self.dns_bootstrap_input.read(cx).value().to_string();

        self.settings.dns.servers = split_list_entries(&servers_raw);
        self.settings.dns.dot_tls_server_name =
            if dot_sni_raw.is_empty() { None } else { Some(dot_sni_raw) };
        self.settings.dns.bootstrap_ips = split_list_entries(&bootstrap_raw);
        self.persist_settings();

        let lang = self.settings.language;
        let msg = tr(lang, "DNS settings saved.", "DNS 设置已保存。").to_owned();
        self.dns_test_note = Some((BadgeTone::Success, msg.clone()));
        self.status_note = msg;
        cx.notify();
    }

    pub(crate) fn apply_dns_preset(
        &mut self,
        mode: DnsMode,
        servers: &str,
        sni: &str,
        bootstrap: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.settings.dns.mode = mode;
        let s_val = servers.to_owned();
        let sni_val = sni.to_owned();
        let b_val = bootstrap.to_owned();
        self.dns_servers_input.update(cx, |st, cx| st.set_value(s_val, window, cx));
        self.dns_dot_sni_input.update(cx, |st, cx| st.set_value(sni_val, window, cx));
        self.dns_bootstrap_input.update(cx, |st, cx| st.set_value(b_val, window, cx));
        self.save_dns_settings_from_inputs(cx);
    }

    pub(crate) fn test_dns_from_inputs(&mut self, cx: &mut Context<Self>) {
        self.save_dns_settings_from_inputs(cx);
        let cfg: NetworkTransportConfig = self.vault.load_network_transport_config();
        let lang = self.settings.language;
        self.dns_test_note = Some((
            BadgeTone::Info,
            tr(lang, "Testing DNS resolver...", "正在测试 DNS 解析...").to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { vault.test_dns_now(Some(cfg)) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                let lang = shell.settings.language;
                match result {
                    Ok((ips, ms, label)) => {
                        let sample = ips.iter().take(2).cloned().collect::<Vec<_>>().join(", ");
                        let msg = if lang.is_zh() {
                            format!("DNS 解析成功（{label} · {ms} ms）：example.com -> {sample}")
                        } else {
                            format!("DNS OK ({label} · {ms} ms): example.com -> {sample}")
                        };
                        shell.dns_test_note = Some((BadgeTone::Success, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(e) => {
                        let msg = if lang.is_zh() {
                            format!("DNS 测试失败：{e}")
                        } else {
                            format!("DNS test failed: {e}")
                        };
                        shell.dns_test_note = Some((BadgeTone::Danger, msg.clone()));
                        shell.status_note = msg;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn save_custom_av_cli_path_from_input(&mut self, cx: &mut Context<Self>) {
        let raw = self.custom_av_cli_input.read(cx).value().trim().to_owned();
        self.settings.custom_av_cli_path = if raw.is_empty() { None } else { Some(raw) };
        self.persist_settings();
        self.security_center.engine_status = self.vault.probe_security_engine_status();
        let lang = self.settings.language;
        let msg = tr(
            lang,
            "Custom AV CLI path updated and engine re-probed.",
            "已更新自定义本地杀毒 CLI 路径并重新探测引擎。",
        )
        .to_owned();
        self.clamav_note = Some((BadgeTone::Info, msg.clone()));
        self.status_note = msg;
        cx.notify();
    }

    /// Asynchronously computes both blob storage stats and full data directory overview
    /// with a single 256-bucket traversal (single-flight, never blocks UI thread).
    pub(crate) fn refresh_settings_storage_async(&mut self, cx: &mut Context<Self>) {
        if self.settings_storage_loading {
            return;
        }
        self.settings_storage_loading = true;
        let vault = self.vault.clone();
        let task = cx
            .background_executor()
            .spawn(async move { vault.blob_and_data_dir_overview() });
        cx.spawn(async move |this, cx| {
            let (st, overview) = task.await;
            let _ = this.update(cx, |shell, cx| {
                shell.storage_stats = st;
                shell.v29.data_overview = overview;
                shell.settings_storage_loaded = true;
                shell.settings_storage_loading = false;
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn refresh_blob_storage_stats(&mut self, cx: &mut Context<Self>) {
        self.refresh_settings_storage_async(cx);
    }

    pub(crate) fn toggle_legacy_blob_migration(&mut self, cx: &mut Context<Self>) {
        let lang = self.settings.language;
        if self.storage_migrating {
            self.storage_migrate_pause
                .store(true, std::sync::atomic::Ordering::Relaxed);
            self.storage_note = Some((
                BadgeTone::Info,
                tr(
                    lang,
                    "Pausing migration after the current batch finishes...",
                    "正在等待当前批次完成后暂停归并...",
                )
                .to_owned(),
            ));
            cx.notify();
            return;
        }
        self.storage_migrating = true;
        self.storage_migrate_pause
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.storage_note = Some((
            BadgeTone::Info,
            tr(
                lang,
                "Compacting legacy flat files into per-account SQLCipher stores...",
                "正在将旧平铺碎文件归并至按账户 SQLCipher 小对象库...",
            )
            .to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        let pause = std::sync::Arc::clone(&self.storage_migrate_pause);
        cx.spawn(async move |this, cx| {
            let mut total_db = 0usize;
            let mut total_bucket = 0usize;
            let mut total_orphans = 0usize;
            let mut total_failed = 0usize;
            let mut total_before = 0u64;
            let mut total_after = 0u64;
            let mut paused = false;
            loop {
                if pause.load(std::sync::atomic::Ordering::Relaxed) {
                    paused = true;
                    break;
                }
                let v = vault.clone();
                let step = cx
                    .background_executor()
                    .spawn(async move { v.migrate_legacy_blobs_step(200) })
                    .await;
                let report = match step {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = this.update(cx, |shell, cx| {
                            shell.storage_migrating = false;
                            shell.storage_stats = shell.vault.blob_storage_stats();
                            shell.storage_note = Some((BadgeTone::Danger, e));
                            cx.notify();
                        });
                        return;
                    }
                };
                total_db += report.migrated_to_db;
                total_bucket += report.moved_to_bucket;
                total_orphans += report.orphans_removed;
                total_failed += report.failed;
                total_before = total_before.saturating_add(report.bytes_before);
                total_after = total_after.saturating_add(report.bytes_after);

                let remaining = report.remaining_legacy_files;
                let done = report.processed == 0 || remaining == 0;
                let _ = this.update(cx, |shell, cx| {
                    shell.storage_stats = shell.vault.blob_storage_stats();
                    let lang = shell.settings.language;
                    shell.storage_note = Some((
                        BadgeTone::Info,
                        if lang.is_zh() {
                            format!(
                                "归并进度：入库 {total_db} · 分桶 {total_bucket} · 孤儿清理 {total_orphans} · 剩余旧文件 {remaining}"
                            )
                        } else {
                            format!(
                                "Compacting: {total_db} in DB · {total_bucket} bucketed · {total_orphans} orphans cleaned · {remaining} left"
                            )
                        },
                    ));
                    cx.notify();
                });
                if done {
                    break;
                }
            }

            let _ = this.update(cx, |shell, cx| {
                shell.storage_migrating = false;
                shell.storage_stats = shell.vault.blob_storage_stats();
                let lang = shell.settings.language;
                let tone = if total_failed > 0 {
                    BadgeTone::Warning
                } else {
                    BadgeTone::Success
                };
                let before_mb = total_before as f64 / (1024.0 * 1024.0);
                let after_mb = total_after as f64 / (1024.0 * 1024.0);
                shell.storage_note = Some((
                    tone,
                    if paused {
                        if lang.is_zh() {
                            format!(
                                "归并已暂停（可随时继续）：已入库 {total_db}、分桶 {total_bucket}、清理孤儿 {total_orphans}、失败 {total_failed}。"
                            )
                        } else {
                            format!(
                                "Compaction paused (resumable): {total_db} in DB, {total_bucket} bucketed, {total_orphans} orphans cleaned, {total_failed} failed."
                            )
                        }
                    } else if lang.is_zh() {
                        format!(
                            "归并完成：入库 {total_db}、分桶 {total_bucket}、清理孤儿 {total_orphans}、失败 {total_failed}（对象体 {before_mb:.2} MiB -> {after_mb:.2} MiB）。"
                        )
                    } else {
                        format!(
                            "Compaction complete: {total_db} in DB, {total_bucket} bucketed, {total_orphans} orphans cleaned, {total_failed} failed ({before_mb:.2} MiB -> {after_mb:.2} MiB)."
                        )
                    },
                ));
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn run_blob_gc_and_vacuum(&mut self, cx: &mut Context<Self>) {
        if self.storage_gc_busy || self.storage_migrating {
            return;
        }
        self.storage_gc_busy = true;
        let lang = self.settings.language;
        self.storage_note = Some((
            BadgeTone::Info,
            tr(
                lang,
                "Scanning orphan blobs and shrinking SQLCipher pages...",
                "正在扫描孤儿对象并执行增量页回收...",
            )
            .to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.gc_and_vacuum_all_blobs(512) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.storage_gc_busy = false;
                shell.storage_stats = shell.vault.blob_storage_stats();
                let lang = shell.settings.language;
                shell.storage_note = Some(match res {
                    Ok(stats) => {
                        let b_mb = stats.bytes_before as f64 / (1024.0 * 1024.0);
                        let a_mb = stats.bytes_after as f64 / (1024.0 * 1024.0);
                        (
                            BadgeTone::Success,
                            if lang.is_zh() {
                                format!(
                                    "GC 与缩容完成：清理孤儿 {} 个（小对象库 {b_mb:.2} MiB -> {a_mb:.2} MiB）。",
                                    stats.orphan_rows_deleted
                                )
                            } else {
                                format!(
                                    "GC & shrink complete: removed {} orphan(s) (DBs {b_mb:.2} MiB -> {a_mb:.2} MiB).",
                                    stats.orphan_rows_deleted
                                )
                            },
                        )
                    }
                    Err(e) => (BadgeTone::Danger, e),
                });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn install_portable_clamav_clicked(&mut self, cx: &mut Context<Self>) {
        if self.clamav_busy {
            return;
        }
        self.clamav_busy = true;
        let lang = self.settings.language;
        let start_msg = if lang.is_zh() {
            format!(
                "正在静默下载 ClamAV {} 便携版并校验 SHA-256（约 226 MB，请耐心等待）…",
                mail_protocol::clamav_installer::CLAMAV_WIN_VERSION
            )
        } else {
            format!(
                "Silently downloading ClamAV {} portable archive and verifying SHA-256 (~226 MB)...",
                mail_protocol::clamav_installer::CLAMAV_WIN_VERSION
            )
        };
        self.clamav_note = Some((BadgeTone::Info, start_msg.clone()));
        self.status_note = start_msg;
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let stage1 = cx
                .background_executor()
                .spawn(async move { vault.install_portable_clamav_stage1() })
                .await;

            let mut should_update_db = false;
            let mut proxy_warn: Option<String> = None;
            let _ = this.update(cx, |shell, cx| {
                let lang = shell.settings.language;
                match stage1 {
                    Ok(receipt) => {
                        let path_str = receipt.clamscan_path.display().to_string();
                        shell.settings.custom_av_cli_path = Some(path_str.clone());
                        shell.pending_av_cli_input_sync = Some(path_str.clone());
                        proxy_warn = receipt.proxy_warning;
                        should_update_db = true;
                        let msg = if lang.is_zh() {
                            format!(
                                "已将 ClamAV {} 绿色安装至 `{}` 并配置 CLI 路径，正在静默拉取病毒库…",
                                receipt.version,
                                receipt.install_dir.display()
                            )
                        } else {
                            format!(
                                "Installed portable ClamAV {} to `{}` and configured CLI path; updating signatures silently...",
                                receipt.version,
                                receipt.install_dir.display()
                            )
                        };
                        shell.clamav_note = Some((BadgeTone::Info, msg.clone()));
                        shell.status_note = msg;
                        shell.refresh_outbound_ledger();
                    }
                    Err(err) if err.starts_with("LINUX_SYSTEM_CLAMAV:") => {
                        let sys_bin = err.trim_start_matches("LINUX_SYSTEM_CLAMAV:").to_owned();
                        shell.clamav_busy = false;
                        shell.settings.custom_av_cli_path = Some(sys_bin.clone());
                        shell.pending_av_cli_input_sync = Some(sys_bin.clone());
                        shell.security_center.engine_status =
                            shell.vault.probe_security_engine_status();
                        let msg = if lang.is_zh() {
                            format!("检测到系统已安装 ClamAV，已自动配置路径：`{sys_bin}`。")
                        } else {
                            format!("Detected system ClamAV and configured path: `{sys_bin}`.")
                        };
                        shell.clamav_note = Some((BadgeTone::Success, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(err) => {
                        shell.clamav_busy = false;
                        let msg = if lang.is_zh() {
                            format!("ClamAV 安装失败：{err}")
                        } else {
                            format!("ClamAV install failed: {err}")
                        };
                        shell.clamav_note = Some((BadgeTone::Danger, msg.clone()));
                        shell.status_note = msg;
                    }
                }
                cx.notify();
            });

            if !should_update_db {
                return;
            }

            let vault2 = this
                .read_with(cx, |shell, _| shell.vault.clone())
                .ok();
            let Some(vault2) = vault2 else {
                return;
            };
            let db_res = cx
                .background_executor()
                .spawn(async move { vault2.update_clamav_signatures() })
                .await;

            let _ = this.update(cx, |shell, cx| {
                shell.clamav_busy = false;
                let lang = shell.settings.language;
                match db_res {
                    Ok((summary, status)) => {
                        shell.security_center.engine_status = status.clone();
                        let mut msg = if lang.is_zh() {
                            format!("ClamAV 已就绪：{}（{}）", status.detail, summary)
                        } else {
                            format!("ClamAV ready: {} ({})", status.detail, summary)
                        };
                        if let Some(w) = proxy_warn {
                            msg.push_str(&format!(" · {w}"));
                        }
                        let tone = if status.available && !status.outdated {
                            BadgeTone::Success
                        } else {
                            BadgeTone::Warning
                        };
                        shell.clamav_note = Some((tone, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(err) => {
                        shell.security_center.engine_status =
                            shell.vault.probe_security_engine_status();
                        let mut msg = if lang.is_zh() {
                            format!(
                                "ClamAV 程序已安装并配置 CLI 路径，但首次更新病毒库失败：{err}（可稍后点击「更新病毒库」重试）"
                            )
                        } else {
                            format!(
                                "ClamAV installed and CLI path configured, but initial signature update failed: {err} (retry via Update Signatures)"
                            )
                        };
                        if let Some(w) = proxy_warn {
                            msg.push_str(&format!(" · {w}"));
                        }
                        shell.clamav_note = Some((BadgeTone::Warning, msg.clone()));
                        shell.status_note = msg;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn update_clamav_signatures_clicked(&mut self, cx: &mut Context<Self>) {
        if self.clamav_busy {
            return;
        }
        self.clamav_busy = true;
        let lang = self.settings.language;
        let msg = tr(
            lang,
            "Silently updating ClamAV virus signatures via freshclam...",
            "正在通过 freshclam 静默更新 ClamAV 病毒库…",
        )
        .to_owned();
        self.clamav_note = Some((BadgeTone::Info, msg.clone()));
        self.status_note = msg;
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { vault.update_clamav_signatures() })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.clamav_busy = false;
                let lang = shell.settings.language;
                match res {
                    Ok((summary, status)) => {
                        shell.security_center.engine_status = status.clone();
                        let tone = if status.available && !status.outdated {
                            BadgeTone::Success
                        } else {
                            BadgeTone::Warning
                        };
                        let note = if lang.is_zh() {
                            format!("病毒库更新完成：{}（{}）", status.detail, summary)
                        } else {
                            format!("Signatures updated: {} ({})", status.detail, summary)
                        };
                        shell.clamav_note = Some((tone, note.clone()));
                        shell.status_note = note;
                    }
                    Err(err) => {
                        let note = if lang.is_zh() {
                            format!("更新病毒库失败：{err}")
                        } else {
                            format!("Signature update failed: {err}")
                        };
                        shell.clamav_note = Some((BadgeTone::Danger, note.clone()));
                        shell.status_note = note;
                    }
                }
                shell.refresh_outbound_ledger();
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn refresh_thunderbird_profiles(&mut self, cx: &mut Context<Self>) {
        self.tb_detected_profiles = self.vault.discover_thunderbird_profiles();
        let lang = self.settings.language;
        let cnt = self.tb_detected_profiles.len();
        self.import_note = Some((
            BadgeTone::Info,
            if lang.is_zh() {
                format!("已探测到 {cnt} 个本机 Thunderbird 配置目录。")
            } else {
                format!("Detected {cnt} local Thunderbird profile(s).")
            },
        ));
        cx.notify();
    }

    pub(crate) fn run_thunderbird_profile_migration(
        &mut self,
        source_path: std::path::PathBuf,
        cx: &mut Context<Self>,
    ) {
        if self.import_in_flight {
            return;
        }
        let primary_pw = self.tb_primary_pw_input.read(cx).value().to_string();
        let include_messages = self.tb_include_messages;
        let lang = self.settings.language;
        self.import_in_flight = true;
        self.import_note = Some((
            BadgeTone::Info,
            tr(
                lang,
                "Importing Thunderbird accounts, decrypting saved passwords, and configuring IMAP/SMTP...",
                "正在导入 Thunderbird 账户、解密保存的密码并配置 IMAP/SMTP...",
            )
            .to_owned(),
        ));
        cx.notify();

        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    vault.import_thunderbird_profile(&source_path, &primary_pw, include_messages)
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.import_in_flight = false;
                let lang = shell.settings.language;
                match res {
                    Ok(sum) => {
                        shell.accounts = shell.vault.list_accounts().unwrap_or_default();
                        shell.folders = shell.vault.list_folders(None).unwrap_or_default();
                        shell.configured_endpoint_accounts = shell
                            .vault
                            .list_configured_endpoint_account_ids()
                            .into_iter()
                            .collect();
                        shell.reload_messages_from_vault(cx);
                        if shell.settings.auto_sync_idle {
                            shell.restart_idle_watcher(cx);
                        }

                        let tone = if sum.accounts_ready_password > 0 {
                            BadgeTone::Success
                        } else {
                            BadgeTone::Warning
                        };
                        let mut msg = if lang.is_zh() {
                            format!(
                                "Thunderbird 迁移完成：共导入 {} 个账户（{} 个密码账户已就绪 · {} 个未匹配到密码 · {} 个 OAuth2 账户需重新授权 · 解密密码 {} 条 · 导入历史邮件 {} 封）",
                                sum.accounts_imported,
                                sum.accounts_ready_password,
                                sum.accounts_missing_password,
                                sum.accounts_need_oauth,
                                sum.passwords_decrypted,
                                sum.messages_imported
                            )
                        } else {
                            format!(
                                "Thunderbird migration complete: {} account(s) imported ({} password ready · {} missing password · {} OAuth2 need re-auth · {} password(s) decrypted · {} message(s) imported)",
                                sum.accounts_imported,
                                sum.accounts_ready_password,
                                sum.accounts_missing_password,
                                sum.accounts_need_oauth,
                                sum.passwords_decrypted,
                                sum.messages_imported
                            )
                        };
                        if sum.accounts_skipped_pop3 > 0 {
                            msg.push_str(&if lang.is_zh() {
                                format!(" · 跳过 {} 个仅 POP3 账户", sum.accounts_skipped_pop3)
                            } else {
                                format!(" · skipped {} POP3-only account(s)", sum.accounts_skipped_pop3)
                            });
                        }
                        if !sum.warnings.is_empty() {
                            let sample = sum
                                .warnings
                                .iter()
                                .take(3)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(" | ");
                            msg.push_str(&format!(" · {sample}"));
                        }
                        shell.import_note = Some((tone, msg.clone()));
                        shell.status_note = msg;
                    }
                    Err(e) => {
                        let msg = if lang.is_zh() {
                            format!("Thunderbird 账户迁移失败：{e}")
                        } else {
                            format!("Thunderbird migration failed: {e}")
                        };
                        shell.import_note = Some((BadgeTone::Danger, msg.clone()));
                        shell.status_note = msg;
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn trigger_thunderbird_import_picker(
        &mut self,
        is_zip: bool,
        cx: &mut Context<Self>,
    ) {
        if self.import_in_flight {
            return;
        }
        let lang = self.settings.language;
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: is_zip,
            directories: !is_zip,
            multiple: false,
            prompt: Some(
                if is_zip {
                    tr(
                        lang,
                        "Select Thunderbird Export .zip archive (Tools -> Export)",
                        "选择 Thunderbird 导出的 .zip 备份包（工具 -> 导出）",
                    )
                } else {
                    tr(
                        lang,
                        "Select Thunderbird Profile folder (containing prefs.js, key4.db, logins.json)",
                        "选择 Thunderbird 配置目录（包含 prefs.js、key4.db、logins.json）",
                    )
                }
                .into(),
            ),
        });
        cx.spawn(async move |this, cx| {
            let selected = match rx.await {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => paths.remove(0),
                _ => return,
            };
            let _ = this.update(cx, |shell, cx| {
                shell.run_thunderbird_profile_migration(selected, cx);
            });
        })
        .detach();
    }

    pub(crate) fn trigger_mail_import(&mut self, directories: bool, cx: &mut Context<Self>) {
        if self.import_in_flight {
            return;
        }
        let lang = self.settings.language;
        let target_folder = {
            let v = self.import_folder_name_input.read(cx).value().trim().to_owned();
            if v.is_empty() { "Imported".to_owned() } else { v }
        };
        let target_account_id = self.active_account_id.clone();
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: !directories,
            directories,
            multiple: !directories,
            prompt: Some(
                if directories {
                    tr(
                        lang,
                        "Select folder containing .eml / Foxmail / Thunderbird mailbox exports",
                        "选择包含 .eml / Foxmail / Thunderbird 导出文件的文件夹",
                    )
                } else {
                    tr(
                        lang,
                        "Select .eml, .mbox, .box, or Thunderbird mailbox file(s)",
                        "选择 .eml、.mbox、.box 或 Thunderbird 无扩展名邮箱文件",
                    )
                }
                .into(),
            ),
        });
        let vault = self.vault.clone();
        cx.spawn(async move |this, cx| {
            let selected = match rx.await {
                Ok(Ok(Some(paths))) if !paths.is_empty() => paths,
                _ => return,
            };
            let _ = this.update(cx, |shell, cx| {
                shell.import_in_flight = true;
                shell.import_note = Some((
                    BadgeTone::Info,
                    tr(
                        shell.settings.language,
                        "Importing messages offline into encrypted vault...",
                        "正在离线导入并加密写入本地保险库...",
                    )
                    .to_owned(),
                ));
                cx.notify();
            });
            let result = cx
                .background_executor()
                .spawn(async move {
                    let mut total_scanned = 0usize;
                    let mut imported = 0usize;
                    let mut skipped = 0usize;
                    let mut failed = 0usize;
                    let mut last_folder_id = String::new();
                    let mut last_folder_name = target_folder.clone();
                    let mut last_acct_id = target_account_id.clone().unwrap_or_default();
                    let mut sample_err: Option<String> = None;
                    for path in selected {
                        match vault.import_mail_from_path(
                            &path,
                            target_account_id.as_deref(),
                            &target_folder,
                        ) {
                            Ok(sum) => {
                                total_scanned += sum.total_scanned;
                                imported += sum.imported;
                                skipped += sum.skipped_duplicates;
                                failed += sum.failed;
                                last_folder_id = sum.target_folder_id;
                                last_folder_name = sum.target_folder_name;
                                last_acct_id = sum.target_account_id;
                                if sample_err.is_none() {
                                    sample_err = sum.errors_sample.into_iter().next();
                                }
                            }
                            Err(e) => {
                                failed += 1;
                                if sample_err.is_none() {
                                    sample_err = Some(e);
                                }
                            }
                        }
                    }
                    (
                        total_scanned,
                        imported,
                        skipped,
                        failed,
                        last_acct_id,
                        last_folder_id,
                        last_folder_name,
                        sample_err,
                    )
                })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.import_in_flight = false;
                let (scanned, imported, skipped, failed, acct_id, folder_id, folder_name, err) =
                    result;
                shell.accounts = shell.vault.list_accounts().unwrap_or_default();
                shell.folders = shell.vault.list_folders(None).unwrap_or_default();
                if !folder_id.is_empty() {
                    shell.active_account_id = if acct_id.is_empty() {
                        shell.active_account_id.clone()
                    } else {
                        Some(acct_id)
                    };
                    shell.active_folder_id = folder_id;
                    shell.reload_messages_from_vault(cx);
                }
                let lang = shell.settings.language;
                let tone = if failed > 0 && imported == 0 {
                    BadgeTone::Danger
                } else if failed > 0 {
                    BadgeTone::Warning
                } else {
                    BadgeTone::Success
                };
                let mut msg = if lang.is_zh() {
                    format!(
                        "导入完成（目标文件夹：{folder_name}）：扫描 {scanned} 封 · 成功 {imported} 封 · 跳过重复 {skipped} 封 · 失败 {failed} 封"
                    )
                } else {
                    format!(
                        "Import complete (folder: {folder_name}): scanned {scanned} · imported {imported} · skipped duplicates {skipped} · failed {failed}"
                    )
                };
                if let Some(e) = err {
                    msg.push_str(&format!(" · {e}"));
                }
                shell.import_note = Some((tone, msg.clone()));
                shell.status_note = msg;
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn render_v25_network_and_av_cards(
        &self,
        p: &TmailPalette,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.settings.language;
        let card = |title: &'static str, body: Div| {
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
        let chip = |id: ElementId, label: String, active: bool| {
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
        let field_box = |id: &'static str, w_px: f32, input: AnyElement| {
            div()
                .id(id)
                .w(p.sp(w_px))
                .px(p.sp(8.0))
                .py(p.sp(3.0))
                .rounded(p.r_md)
                .bg(p.list)
                .border_1()
                .border_color(p.border_subtle)
                .child(input)
        };

        // --- Card 1: Global Proxy ---
        let mut proxy_body = div()
            .flex()
            .flex_col()
            .gap(p.sp(8.0))
            .child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "When enabled, all outbound connections (IMAP, SMTP, JMAP, OAuth2, privacy proxy, updater, DoH/DoT) route through this proxy unless bypassed below.",
                        "启用后，所有外部连接（IMAP/SMTP/JMAP/OAuth2/隐私代理/更新器/DoH/DoT）均经过代理，白名单内的地址除外。",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(p.sp(6.0))
                    .child(
                        chip(
                            SharedString::from("set-proxy-off").into(),
                            tr(lang, "Disabled", "关闭").to_owned(),
                            self.settings.proxy.mode == ProxyMode::Disabled,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.proxy.mode = ProxyMode::Disabled;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-proxy-http").into(),
                            "HTTP".to_owned(),
                            self.settings.proxy.mode == ProxyMode::Http,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.proxy.mode = ProxyMode::Http;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-proxy-socks5").into(),
                            tr(lang, "SOCKS5 (Remote DNS)", "SOCKS5（远端解析）").to_owned(),
                            self.settings.proxy.mode == ProxyMode::Socks5,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.proxy.mode = ProxyMode::Socks5;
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
                    .child(field_box(
                        "set-proxy-host",
                        200.0,
                        Input::new(&self.proxy_host_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(field_box(
                        "set-proxy-port",
                        80.0,
                        Input::new(&self.proxy_port_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(field_box(
                        "set-proxy-user",
                        130.0,
                        Input::new(&self.proxy_user_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(field_box(
                        "set-proxy-pass",
                        140.0,
                        Input::new(&self.proxy_pass_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    )),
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
                            .child(tr(
                                lang,
                                "Bypass Whitelist (comma-separated: exact host, *.domain, IP, CIDR):",
                                "白名单绕过（逗号分隔：精确域名、*.域名、IP、CIDR 网段）：",
                            )),
                    )
                    .child(field_box(
                        "set-proxy-bypass",
                        440.0,
                        Input::new(&self.proxy_bypass_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .id("set-proxy-save")
                            .px(p.sp(10.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(p.accent)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_on_accent)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, win, cx| {
                                this.save_proxy_settings_from_inputs(win, cx);
                            }))
                            .child(tr(lang, "Save Proxy", "保存代理")),
                    )
                    .child(
                        chip(
                            SharedString::from("set-proxy-test").into(),
                            tr(lang, "Test Proxy", "测试代理连接").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.test_proxy_from_inputs(win, cx);
                        })),
                    )
                    .when(self.settings.proxy.has_password, |d| {
                        d.child(
                            chip(
                                SharedString::from("set-proxy-clear-pw").into(),
                                tr(lang, "Clear Saved Password", "清除已存密码").to_owned(),
                                false,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_proxy_password_now(cx);
                            })),
                        )
                    }),
            );

        if self.settings.proxy.mode != ProxyMode::Disabled
            && self.settings.dns.mode == DnsMode::PlainUdp
        {
            let (wbg, wfg, wbdr) = p.badge_colors(BadgeTone::Warning);
            proxy_body = proxy_body.child(
                div()
                    .p(p.sp(8.0))
                    .rounded(p.r_sm)
                    .bg(wbg)
                    .border_1()
                    .border_color(wbdr)
                    .text_size(p.sp(11.0))
                    .text_color(wfg)
                    .child(tr(
                        lang,
                        "Tip: Proxy is enabled while DNS is set to Plain UDP. Mail/HTTPS traffic already resolves remotely via proxy; switch DNS to DoH or DoT so manual DKIM lookups also tunnel through the proxy.",
                        "提示：当前已启用代理且 DNS 为普通 UDP。收发邮件与图片会通过代理隧道解析；建议将 DNS 切换为 DoH 或 DoT，以便手动 DKIM 查询也经由代理隧道。",
                    )),
            );
        }

        if let Some((tone, msg)) = &self.proxy_test_note {
            let (bg, fg, bdr) = p.badge_colors(*tone);
            proxy_body = proxy_body.child(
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

        // --- Card 2: Custom & Encrypted DNS ---
        let mut dns_body = div()
            .flex()
            .flex_col()
            .gap(p.sp(8.0))
            .child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "Configure plain DNS (e.g. 1.1.1.1), DNS-over-TLS (DoT :853), or DNS-over-HTTPS (DoH RFC 8484).",
                        "可配置普通 DNS（如 1.1.1.1）、加密 DoT（TLS :853）或 DoH（HTTPS RFC 8484）。",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(p.sp(6.0))
                    .child(
                        chip(
                            SharedString::from("set-dns-sys").into(),
                            tr(lang, "System Default", "系统默认").to_owned(),
                            self.settings.dns.mode == DnsMode::System,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.dns.mode = DnsMode::System;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-udp").into(),
                            tr(lang, "Plain UDP", "普通 UDP").to_owned(),
                            self.settings.dns.mode == DnsMode::PlainUdp,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.dns.mode = DnsMode::PlainUdp;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-dot").into(),
                            "DoT (TLS)".to_owned(),
                            self.settings.dns.mode == DnsMode::DoT,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.dns.mode = DnsMode::DoT;
                            this.persist_settings();
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-doh").into(),
                            "DoH (HTTPS)".to_owned(),
                            self.settings.dns.mode == DnsMode::DoH,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings.dns.mode = DnsMode::DoH;
                            this.persist_settings();
                            cx.notify();
                        })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(p.sp(6.0))
                    .child(
                        chip(
                            SharedString::from("set-dns-pre-cf-doh").into(),
                            "Cloudflare DoH".to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.apply_dns_preset(
                                DnsMode::DoH,
                                "https://1.1.1.1/dns-query",
                                "",
                                "",
                                win,
                                cx,
                            );
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-pre-ali-doh").into(),
                            "AliDNS DoH".to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.apply_dns_preset(
                                DnsMode::DoH,
                                "https://dns.alidns.com/dns-query",
                                "",
                                "223.5.5.5",
                                win,
                                cx,
                            );
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-pre-gg-doh").into(),
                            "Google DoH".to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.apply_dns_preset(
                                DnsMode::DoH,
                                "https://dns.google/dns-query",
                                "",
                                "8.8.8.8",
                                win,
                                cx,
                            );
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-pre-q9-dot").into(),
                            "Quad9 DoT".to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.apply_dns_preset(
                                DnsMode::DoT,
                                "9.9.9.9:853",
                                "dns.quad9.net",
                                "",
                                win,
                                cx,
                            );
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-pre-cf-udp").into(),
                            "1.1.1.1 (UDP)".to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, win, cx| {
                            this.apply_dns_preset(
                                DnsMode::PlainUdp,
                                "1.1.1.1, 223.5.5.5",
                                "",
                                "",
                                win,
                                cx,
                            );
                        })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(field_box(
                        "set-dns-servers",
                        300.0,
                        Input::new(&self.dns_servers_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(field_box(
                        "set-dns-sni",
                        160.0,
                        Input::new(&self.dns_dot_sni_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(field_box(
                        "set-dns-bootstrap",
                        140.0,
                        Input::new(&self.dns_bootstrap_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    )),
            )
            .child(
                div()
                    .flex()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .id("set-dns-save")
                            .px(p.sp(10.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(p.accent)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_on_accent)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_dns_settings_from_inputs(cx);
                            }))
                            .child(tr(lang, "Save DNS", "保存 DNS")),
                    )
                    .child(
                        chip(
                            SharedString::from("set-dns-test").into(),
                            tr(lang, "Test DNS", "测试 DNS 解析").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.test_dns_from_inputs(cx);
                        })),
                    ),
            );

        if let Some((tone, msg)) = &self.dns_test_note {
            let (bg, fg, bdr) = p.badge_colors(*tone);
            dns_body = dns_body.child(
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

        // --- Card 3: ClamAV Portable Installer & Optional Custom Local CLI AV Scanner ---
        let eng = &self.security_center.engine_status;
        let eng_tone = if !eng.available || eng.outdated {
            BadgeTone::Warning
        } else if eng.detail.contains("no MpCmdRun CLI receipt") {
            BadgeTone::Neutral
        } else {
            BadgeTone::Success
        };
        let (eng_bg, eng_fg, eng_bdr) = p.badge_colors(eng_tone);
        let install_dir_display = self.vault.default_clamav_dir_display();
        let has_portable_freshclam = self.vault.resolved_clamav_dir().is_some();

        let mut av_body = div()
            .flex()
            .flex_col()
            .w_full()
            .min_w_0()
            .gap(p.sp(8.0))
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "One-click silent portable install of official ClamAV (SHA-256 verified) inside Tmail's install folder, coexisting safely with Huorong / third-party real-time AV to provide real per-file CLI receipts. Or specify a custom CLI scanner path below.",
                        "可一键在 Tmail 安装目录内静默绿色安装官方 ClamAV（SHA-256 校验），与火绒等实时防护并存以提供可信的逐文件 CLI 扫描回执；也可在下方手动填写自定义命令行杀毒路径。",
                    )),
            )
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .px(p.sp(8.0))
                    .py(p.sp(4.0))
                    .rounded(p.r_md)
                    .bg(eng_bg)
                    .border_1()
                    .border_color(eng_bdr)
                    .text_size(p.sp(11.0))
                    .text_color(eng_fg)
                    .child(format!("{} · {}", eng.engine_name, eng.detail)),
            )
            .child(
                div()
                    .text_size(p.sp(11.0))
                    .text_color(p.text_tertiary)
                    .child(if lang.is_zh() {
                        format!("便携安装目标目录：{install_dir_display}")
                    } else {
                        format!("Portable install target: {install_dir_display}")
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .id("set-clamav-install")
                            .px(p.sp(10.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(if self.clamav_busy {
                                p.subtle_fill
                            } else {
                                p.accent
                            })
                            .text_size(p.sp(11.5))
                            .text_color(if self.clamav_busy {
                                p.text_secondary
                            } else {
                                p.text_on_accent
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.install_portable_clamav_clicked(cx);
                            }))
                            .child(if self.clamav_busy {
                                tr(lang, "Installing ClamAV...", "正在安装 ClamAV…").to_owned()
                            } else if lang.is_zh() {
                                format!(
                                    "一键绿色安装 ClamAV（v{}）",
                                    mail_protocol::clamav_installer::CLAMAV_WIN_VERSION
                                )
                            } else {
                                format!(
                                    "Silent Portable Install ClamAV (v{})",
                                    mail_protocol::clamav_installer::CLAMAV_WIN_VERSION
                                )
                            }),
                    )
                    .when(has_portable_freshclam, |d| {
                        d.child(
                            div()
                                .id("set-clamav-update-db")
                                .px(p.sp(10.0))
                                .py(p.sp(4.0))
                                .rounded(p.r_md)
                                .bg(p.subtle_fill)
                                .border_1()
                                .border_color(p.border_subtle)
                                .text_size(p.sp(11.5))
                                .text_color(p.text_primary)
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.update_clamav_signatures_clicked(cx);
                                }))
                                .child(tr(lang, "Update Signatures", "更新病毒库")),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(field_box(
                        "set-custom-av-path",
                        360.0,
                        Input::new(&self.custom_av_cli_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(
                        div()
                            .id("set-custom-av-save")
                            .px(p.sp(10.0))
                            .py(p.sp(4.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(p.sp(11.5))
                            .text_color(p.text_primary)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_custom_av_cli_path_from_input(cx);
                            }))
                            .child(tr(lang, "Save & Re-Probe", "保存并重探")),
                    ),
            );

        if let Some((tone, msg)) = &self.clamav_note {
            let (nbg, nfg, nbdr) = p.badge_colors(*tone);
            av_body = av_body.child(
                div()
                    .p(p.sp(8.0))
                    .rounded(p.r_sm)
                    .bg(nbg)
                    .border_1()
                    .border_color(nbdr)
                    .text_size(p.sp(11.0))
                    .text_color(nfg)
                    .child(msg.clone()),
            );
        }

        // --- Card 4: Full Account + Password + Mail Migration (Thunderbird / Foxmail / EML / MBOX) ---
        let mut tb_profiles_row = div().flex().flex_wrap().items_center().gap(p.sp(6.0));
        if self.tb_detected_profiles.is_empty() {
            tb_profiles_row = tb_profiles_row.child(
                div()
                    .text_size(p.sp(11.0))
                    .text_color(p.text_tertiary)
                    .child(tr(
                        lang,
                        "No local Thunderbird profile auto-detected; pick a profile folder or Export .zip below.",
                        "未自动探测到本机 Thunderbird 配置目录，请在下方手动选择配置目录或导出的 .zip 备份包。",
                    )),
            );
        } else {
            for (idx, prof) in self.tb_detected_profiles.iter().enumerate() {
                let p_path = prof.path.clone();
                let badge = if prof.has_key4 && prof.has_logins {
                    tr(lang, "Accounts + Passwords", "含账户与密码")
                } else {
                    tr(lang, "Accounts only", "仅账户配置")
                };
                tb_profiles_row = tb_profiles_row.child(
                    div()
                        .id(("btn-tb-oneclick", idx))
                        .px(p.sp(10.0))
                        .py(p.sp(4.0))
                        .rounded(p.r_md)
                        .bg(p.accent)
                        .text_size(p.sp(11.5))
                        .text_color(p.text_on_accent)
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.run_thunderbird_profile_migration(p_path.clone(), cx);
                        }))
                        .child(format!("⚡ {} ({badge})", prof.name)),
                );
            }
        }

        let mut import_body = div()
            .flex()
            .flex_col()
            .gap(p.sp(10.0))
            .child(
                div()
                    .text_size(p.sp(12.0))
                    .text_color(p.text_primary)
                    .child(tr(
                        lang,
                        "1) One-Click Thunderbird Account + Password Migration (IMAP/SMTP Ready Immediately)",
                        "1）一键迁移 Thunderbird 全部账户与密码（导入后直接管理与收发邮件）",
                    )),
            )
            .child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "Reads prefs.js + key4.db + logins.json locally (zero network). Password accounts sync immediately; OAuth2 accounts (Gmail/Outlook) import full server settings and only need one-click re-auth.",
                        "本地只读解析 prefs.js + key4.db + logins.json（零外联）。密码认证账户导入后立即可收发同步；OAuth2 账户（Gmail/Outlook）导入完整配置后点击一次重新授权即可。",
                    )),
            )
            .child(tb_profiles_row)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(field_box(
                        "set-tb-primary-pw",
                        250.0,
                        Input::new(&self.tb_primary_pw_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(
                        chip(
                            SharedString::from("set-tb-inc-msgs").into(),
                            if self.tb_include_messages {
                                tr(lang, "Also Import Local Mail ✓", "同时导入本地历史邮件 ✓").to_owned()
                            } else {
                                tr(lang, "Accounts & Passwords Only", "仅导入账户与密码").to_owned()
                            },
                            self.tb_include_messages,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.tb_include_messages = !this.tb_include_messages;
                            cx.notify();
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-tb-pick-dir").into(),
                            tr(lang, "Pick Profile Folder...", "选择配置目录...").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.trigger_thunderbird_import_picker(false, cx);
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-tb-pick-zip").into(),
                            tr(lang, "Pick Export .zip...", "选择导出 .zip...").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.trigger_thunderbird_import_picker(true, cx);
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-tb-rescan").into(),
                            tr(lang, "Re-Detect Local", "重新探测本机").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_thunderbird_profiles(cx);
                        })),
                    ),
            )
            .child(div().h(p.sp(1.0)).w_full().bg(p.border_subtle))
            .child(
                div()
                    .text_size(p.sp(12.0))
                    .text_color(p.text_primary)
                    .child(tr(
                        lang,
                        "2) Standalone Mail Archive Import (.eml / .mbox / Foxmail .box)",
                        "2）独立邮件文件导入（.eml / .mbox / Foxmail .box）",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        div()
                            .text_size(p.sp(11.5))
                            .text_color(p.text_secondary)
                            .child(tr(lang, "Target Folder:", "目标文件夹：")),
                    )
                    .child(field_box(
                        "set-import-folder-name",
                        160.0,
                        Input::new(&self.import_folder_name_input)
                            .small()
                            .appearance(false)
                            .bordered(false)
                            .into_any_element(),
                    ))
                    .child(
                        chip(
                            SharedString::from("set-import-files").into(),
                            tr(
                                lang,
                                "Import Files (.eml / .mbox / .box)",
                                "导入文件（.eml / .mbox / .box）",
                            )
                            .to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.trigger_mail_import(false, cx);
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-import-dir").into(),
                            tr(lang, "Import Folder...", "导入整个文件夹...").to_owned(),
                            self.import_in_flight,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.trigger_mail_import(true, cx);
                        })),
                    ),
            );
        if let Some((tone, msg)) = &self.import_note {
            let (bg, fg, bdr) = p.badge_colors(*tone);
            import_body = import_body.child(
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

        let fmt_mib = |b: u64| format!("{:.2} MiB", b as f64 / (1024.0 * 1024.0));
        let st = &self.storage_stats;
        let mut storage_body = div()
            .flex()
            .flex_col()
            .gap(p.sp(8.0))
            .child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_secondary)
                    .child(tr(
                        lang,
                        "Objects <= 256 KiB (after deflate) are stored in per-account hashed SQLCipher 4 databases (acct_*.db); larger objects use 256-bucket subdirectories. Quarantine stays isolated on disk. Legacy flat files remain seamlessly readable.",
                        "压缩后 <= 256 KiB 的小对象自动存入按账户哈希隔离的 SQLCipher 4 小对象库（acct_*.db）；大对象按 256 路两级目录分桶存放；隔离区保持磁盘物理隔离。旧版平铺碎文件始终可直接读取。",
                    )),
            )
            .child(
                div()
                    .text_size(p.sp(11.5))
                    .text_color(p.text_primary)
                    .child(if lang.is_zh() {
                        format!(
                            "小对象库：{} 个（{}）· 分桶大文件：{} 个（{}）· 待归并旧碎文件：{} 个（{}）· 隔离区：{} 个",
                            st.account_db_count,
                            fmt_mib(st.account_db_bytes),
                            st.bucketed_file_count,
                            fmt_mib(st.bucketed_file_bytes),
                            st.legacy_flat_file_count,
                            fmt_mib(st.legacy_flat_file_bytes),
                            st.quarantine_file_count,
                        )
                    } else {
                        format!(
                            "Small-blob DBs: {} ({}) · Bucketed large files: {} ({}) · Legacy flat files: {} ({}) · Quarantine: {}",
                            st.account_db_count,
                            fmt_mib(st.account_db_bytes),
                            st.bucketed_file_count,
                            fmt_mib(st.bucketed_file_bytes),
                            st.legacy_flat_file_count,
                            fmt_mib(st.legacy_flat_file_bytes),
                            st.quarantine_file_count,
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(p.sp(8.0))
                    .child(
                        chip(
                            SharedString::from("set-storage-refresh").into(),
                            tr(lang, "Refresh Stats", "刷新统计").to_owned(),
                            false,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.refresh_blob_storage_stats(cx);
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-storage-migrate").into(),
                            if self.storage_migrating {
                                tr(lang, "Pause Compaction", "暂停归并").to_owned()
                            } else {
                                tr(lang, "Compact Legacy Files", "归并旧碎文件").to_owned()
                            },
                            self.storage_migrating,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_legacy_blob_migration(cx);
                        })),
                    )
                    .child(
                        chip(
                            SharedString::from("set-storage-gc").into(),
                            if self.storage_gc_busy {
                                tr(lang, "Shrinking...", "回收中...").to_owned()
                            } else {
                                tr(lang, "Run GC & Shrink Space", "清理孤儿并收缩空间").to_owned()
                            },
                            self.storage_gc_busy,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.run_blob_gc_and_vacuum(cx);
                        })),
                    ),
            );
        if let Some((tone, msg)) = &self.storage_note {
            let (bg, fg, bdr) = p.badge_colors(*tone);
            storage_body = storage_body.child(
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
                    "Global Network Proxy (HTTP / SOCKS5 + Whitelist)",
                    "全局网络代理（HTTP / SOCKS5 + 白名单绕过）",
                ),
                proxy_body,
            ))
            .child(card(
                tr(
                    lang,
                    "DNS Resolver (Plain / DoT / DoH)",
                    "DNS 解析设置（普通 / DoT / DoH 加密）",
                ),
                dns_body,
            ))
            .child(card(
                tr(
                    lang,
                    "Encrypted Storage & Small-File Optimization",
                    "加密存储与碎文件优化",
                ),
                storage_body,
            ))
            .child(self.render_v29_backup_and_data_dir_cards(p, cx))
            .child(card(
                tr(
                    lang,
                    "Account & Mail Migration (Thunderbird / Foxmail / EML / MBOX)",
                    "账户与邮件迁移导入（Thunderbird / Foxmail / EML / MBOX）",
                ),
                import_body,
            ))
            .child(card(
                tr(
                    lang,
                    "ClamAV Portable & Local CLI Antivirus Scanner",
                    "ClamAV 绿色安装与本地 CLI 杀毒引擎",
                ),
                av_body,
            ))
            .into_any_element()
    }
}
