//! 4-tab Security Center view (`ui_design_plan_v1.1.md` §6.3):
//! Quarantine · Outbound Ledger · Remote Whitelist · Engines & Sandbox Status.

use crate::theme::TmailPalette;
use gpui::{
    AnyElement, Context, Div, Entity, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::Sizable as _;
use gpui_component::input::{Input, InputState};
use mail_core::domain::{
    PgpKeyRecord, QuarantineEntry, RemoteWhitelistRule, SmimeCertRecord, SpamModelStats,
    SpamRuleKind, SpamRuleRecord, UiLanguage,
};
use mail_core::ledger::OutboundLedgerEntry;
use mail_core::policy::EnterprisePolicy;
use mail_core::presentation::{BadgeTone, tr};
use mail_core::{EgressCategory, SandboxStatus};
use mail_platform::SandboxAuditReport;
use mail_security::scanner::EngineProbeStatus;
use mail_security::visualize_bidi_controls;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecurityCenterTab {
    Quarantine,
    Ledger,
    Whitelist,
    Engines,
    Keys,
}

#[derive(Clone)]
pub struct SecurityCenterState {
    pub active_tab: SecurityCenterTab,
    pub ledger_filter: Option<EgressCategory>,
    pub forensic_mode_unlocked: bool,
    pub pending_forensic_confirm_id: Option<String>,
    pub eicar_self_test_report: Option<(BadgeTone, String)>,
    pub probe_pending: bool,
    pub engine_status: EngineProbeStatus,
    pub sandbox_audit: SandboxAuditReport,
    pub enterprise_policy: EnterprisePolicy,
}

impl SecurityCenterState {
    #[allow(dead_code)]
    pub fn new(
        engine_status: EngineProbeStatus,
        sandbox_audit: SandboxAuditReport,
        enterprise_policy: EnterprisePolicy,
    ) -> Self {
        Self {
            active_tab: SecurityCenterTab::Quarantine,
            ledger_filter: None,
            forensic_mode_unlocked: false,
            pending_forensic_confirm_id: None,
            eicar_self_test_report: None,
            probe_pending: false,
            engine_status,
            sandbox_audit,
            enterprise_policy,
        }
    }

    /// Initializes Security Center immediately with zero blocking subprocess/OS probes.
    /// Background startup hydration fills the live AV/sandbox audit shortly after first paint.
    pub fn new_pending(enterprise_policy: EnterprisePolicy) -> Self {
        Self {
            active_tab: SecurityCenterTab::Quarantine,
            ledger_filter: None,
            forensic_mode_unlocked: false,
            pending_forensic_confirm_id: None,
            eicar_self_test_report: None,
            probe_pending: true,
            engine_status: EngineProbeStatus {
                engine_name: "Detecting...".to_owned(),
                available: false,
                signature_version: None,
                signature_age_days: None,
                outdated: false,
                detail: "Probing local security engine in background...".to_owned(),
            },
            sandbox_audit: SandboxAuditReport {
                platform: if cfg!(target_os = "windows") {
                    "windows"
                } else {
                    "linux"
                },
                overall_status: SandboxStatus::Enforced,
                checks: Vec::new(),
            },
            enterprise_policy,
        }
    }

    pub fn has_attention_dot(&self, quarantine_count: usize) -> bool {
        if self.probe_pending {
            return quarantine_count > 0;
        }
        quarantine_count > 0
            || self.sandbox_audit.overall_status != SandboxStatus::Enforced
            || !self.engine_status.available
            || self.engine_status.outdated
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_security_center<V: 'static>(
    state: &SecurityCenterState,
    lang: UiLanguage,
    p: &TmailPalette,
    quarantine_entries: &[QuarantineEntry],
    ledger_entries: &[OutboundLedgerEntry],
    whitelist_rules: &[RemoteWhitelistRule],
    pgp_keys: &[PgpKeyRecord],
    smime_certs: &[SmimeCertRecord],
    spam_stats: SpamModelStats,
    spam_rules: &[SpamRuleRecord],
    spam_rule_kind: SpamRuleKind,
    spam_rule_input: &Entity<InputState>,
    pgp_key_note: Option<&(BadgeTone, String)>,
    on_tab: impl Fn(&mut V, SecurityCenterTab, &mut Context<V>) + 'static + Clone,
    on_delete_quarantine: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_toggle_forensic: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_request_forensic_export: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_confirm_forensic_export: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_cancel_forensic_export: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_filter_ledger: impl Fn(&mut V, Option<EgressCategory>, &mut Context<V>) + 'static + Clone,
    on_clear_ledger: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_revoke_whitelist: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_refresh_engines: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_run_eicar: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_generate_pgp_key: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_import_pgp_clipboard: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_import_sample_peer_pgp: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_copy_pgp_pub: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_delete_pgp_key: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_generate_smime_cert: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_import_smime_clipboard: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_import_sample_peer_smime: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_copy_smime_pem: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_delete_smime_cert: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_reset_spam_model: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    on_set_spam_rule_kind: impl Fn(&mut V, SpamRuleKind, &mut Context<V>) + 'static + Clone,
    on_add_spam_rule: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static + Clone,
    on_delete_spam_rule: impl Fn(&mut V, String, &mut Context<V>) + 'static + Clone,
    on_export_compliance_audit: impl Fn(&mut V, &mut Context<V>) + 'static + Clone,
    cx: &mut Context<V>,
) -> AnyElement {
    let tab_btn = |id: &'static str, label: &'static str, tab: SecurityCenterTab| {
        let active = state.active_tab == tab;
        let cb = on_tab.clone();
        div()
            .id(id)
            .px(px(12.0))
            .py(px(6.0))
            .rounded(p.r_md)
            .bg(if active { p.selected } else { p.subtle_fill })
            .border_1()
            .border_color(if active { p.accent } else { p.border_subtle })
            .text_size(px(12.0))
            .text_color(if active { p.accent } else { p.text_primary })
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| cb(this, tab, cx)))
            .child(label)
    };

    let mut panel = div()
        .id("security-center-scroll")
        .overflow_y_scroll()
        .flex_1()
        .min_w_0()
        .h_full()
        .p(px(20.0))
        .bg(p.reader)
        .flex()
        .flex_col()
        .gap(px(14.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(18.0))
                                .text_color(p.text_primary)
                                .child(tr(
                                    lang,
                                    "Security & Privacy Center",
                                    "安全与隐私中心",
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(p.text_secondary)
                                .child(tr(
                                    lang,
                                    "Quarantine isolation, 7-category egress ledger, composite whitelists, and AV/sandbox telemetry.",
                                    "隔离区管控、7 类外联账本、复合白名单与杀毒/沙箱状态。",
                                )),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(px(8.0))
                .child(tab_btn(
                    "sc-tab-quar",
                    tr(lang, "Quarantine", "隔离区"),
                    SecurityCenterTab::Quarantine,
                ))
                .child(tab_btn(
                    "sc-tab-ledger",
                    tr(lang, "Outbound Ledger", "外联账本"),
                    SecurityCenterTab::Ledger,
                ))
                .child(tab_btn(
                    "sc-tab-wl",
                    tr(lang, "Remote Whitelist", "远程白名单"),
                    SecurityCenterTab::Whitelist,
                ))
                .child(tab_btn(
                    "sc-tab-eng",
                    tr(lang, "Engines & Sandbox", "引擎与沙箱"),
                    SecurityCenterTab::Engines,
                ))
                .child(tab_btn(
                    "sc-tab-keys",
                    tr(lang, "Keys, Certs & Spam", "密钥与反垃圾"),
                    SecurityCenterTab::Keys,
                )),
        );

    let card = |children: Div| {
        div()
            .p(px(14.0))
            .rounded(p.r_lg)
            .bg(p.raised)
            .border_1()
            .border_color(p.border_subtle)
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(children)
    };

    match state.active_tab {
        SecurityCenterTab::Quarantine => {
            let (warn_bg, warn_fg, warn_border) = p.badge_colors(BadgeTone::Warning);
            let (danger_bg, danger_fg, danger_border) = p.badge_colors(BadgeTone::Danger);
            let mut list_box = div().flex().flex_col().gap(px(8.0));

            let cb_toggle = on_toggle_forensic.clone();
            list_box = list_box.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .p(px(10.0))
                    .rounded(p.r_md)
                    .bg(if state.forensic_mode_unlocked {
                        warn_bg
                    } else {
                        p.subtle_fill
                    })
                    .border_1()
                    .border_color(if state.forensic_mode_unlocked {
                        warn_border
                    } else {
                        p.border_subtle
                    })
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(if state.forensic_mode_unlocked {
                                warn_fg
                            } else {
                                p.text_secondary
                            })
                            .child(if state.forensic_mode_unlocked {
                                tr(
                                    lang,
                                    "Forensic Mode UNLOCKED: quarantined export still enforces SHA-256 check, read-only permissions, and `.quarantine` suffix.",
                                    "取证模式已解锁：导出隔离样本仍强制校验 SHA-256、设为只读权限并追加 `.quarantine` 后缀。",
                                )
                            } else {
                                tr(
                                    lang,
                                    "Forensic export locked by default (Infected items cannot be exported or forwarded).",
                                    "取证导出默认锁定（已感染附件禁止导出或转发）。",
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("sc-toggle-forensic")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(p.r_md)
                            .bg(p.chrome)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(px(11.5))
                            .text_color(p.text_primary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_toggle(this, cx)))
                            .child(if state.forensic_mode_unlocked {
                                tr(lang, "Lock Forensic Mode", "锁定取证模式")
                            } else {
                                tr(lang, "Unlock Forensic Mode", "解锁取证模式")
                            }),
                    ),
            );

            if quarantine_entries.is_empty() {
                list_box = list_box.child(
                    div()
                        .text_size(px(12.5))
                        .text_color(p.text_secondary)
                        .child(tr(lang, "No quarantined attachments stored.", "当前没有已隔离的附件。")),
                );
            } else {
                for (idx, q) in quarantine_entries.iter().enumerate() {
                    let safe_name = visualize_bidi_controls(&q.filename);
                    let del_id = q.attachment_id.clone();
                    let exp_id = q.attachment_id.clone();
                    let confirm_id = q.attachment_id.clone();
                    let is_confirming = state
                        .pending_forensic_confirm_id
                        .as_deref()
                        == Some(q.attachment_id.as_str());
                    let cb_del = on_delete_quarantine.clone();
                    let cb_req = on_request_forensic_export.clone();
                    let cb_conf = on_confirm_forensic_export.clone();
                    let cb_canc = on_cancel_forensic_export.clone();

                    let row = div()
                        .p(px(10.0))
                        .rounded(p.r_md)
                        .bg(p.list)
                        .border_1()
                        .border_color(danger_border)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .px(px(6.0))
                                                .py(px(2.0))
                                                .rounded(p.r_sm)
                                                .bg(danger_bg)
                                                .text_size(px(11.0))
                                                .text_color(danger_fg)
                                                .child(
                                                    q.threat_name.clone().unwrap_or_else(|| {
                                                        tr(lang, "Quarantined", "已隔离").to_owned()
                                                    }),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.5))
                                                .text_color(p.text_primary)
                                                .child(safe_name),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap(px(6.0))
                                        .when(state.forensic_mode_unlocked && !is_confirming, |d| {
                                            let exp_btn_id = format!("sc-forensic-req-{idx}");
                                            d.child(
                                                div()
                                                    .id(gpui::SharedString::from(exp_btn_id))
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(p.r_sm)
                                                    .bg(warn_bg)
                                                    .border_1()
                                                    .border_color(warn_border)
                                                    .text_size(px(11.0))
                                                    .text_color(warn_fg)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cb_req(this, exp_id.clone(), cx);
                                                    }))
                                                    .child(tr(lang, "Export .quarantine", "导出 .quarantine")),
                                            )
                                        })
                                        .child({
                                            let del_btn_id = format!("sc-quar-del-{idx}");
                                            div()
                                                .id(gpui::SharedString::from(del_btn_id))
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .rounded(p.r_sm)
                                                .bg(p.subtle_fill)
                                                .text_size(px(11.0))
                                                .text_color(p.text_primary)
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cb_del(this, del_id.clone(), cx);
                                                }))
                                                .child(tr(lang, "Delete", "删除"))
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(p.text_secondary)
                                .child(if lang.is_zh() {
                                    format!(
                                        "发件人：{} · 主题：{} · 引擎：{} · SHA-256：{}",
                                        q.sender_address,
                                        q.message_subject,
                                        q.scan_engine.as_deref().unwrap_or("未知"),
                                        q.sha256_hex
                                            .as_deref()
                                            .map(|h| &h[..h.len().min(16)])
                                            .unwrap_or("未校验"),
                                    )
                                } else {
                                    format!(
                                        "From: {} · Subject: {} · Engine: {} · SHA-256: {}",
                                        q.sender_address,
                                        q.message_subject,
                                        q.scan_engine.as_deref().unwrap_or("Unknown"),
                                        q.sha256_hex
                                            .as_deref()
                                            .map(|h| &h[..h.len().min(16)])
                                            .unwrap_or("unverified"),
                                    )
                                }),
                        )
                        .when(is_confirming, |d| {
                            let c_id = format!("sc-forensic-confirm-{idx}");
                            let x_id = format!("sc-forensic-cancel-{idx}");
                            d.child(
                                div()
                                    .p(px(8.0))
                                    .rounded(p.r_sm)
                                    .bg(danger_bg)
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(danger_fg)
                                            .child(tr(
    lang,
    "Secondary confirmation: export read-only `.quarantine` artifact after SHA-256 verification?",
    "二次确认：是否在进行 SHA-256 校验后导出只读 `.quarantine` 隔离取证文件？",
)),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id(gpui::SharedString::from(c_id))
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(p.r_sm)
                                                    .bg(p.accent)
                                                    .text_size(px(11.0))
                                                    .text_color(p.text_on_accent)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cb_conf(this, confirm_id.clone(), cx);
                                                    }))
                                                    .child(tr(lang, "Confirm Export", "确认导出")),
                                            )
                                            .child(
                                                div()
                                                    .id(gpui::SharedString::from(x_id))
                                                    .px(px(8.0))
                                                    .py(px(3.0))
                                                    .rounded(p.r_sm)
                                                    .bg(p.subtle_fill)
                                                    .text_size(px(11.0))
                                                    .text_color(p.text_secondary)
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cb_canc(this, cx);
                                                    }))
                                                    .child(tr(lang, "Cancel", "取消")),
                                            ),
                                    ),
                            )
                        });
                    list_box = list_box.child(row);
                }
            }
            panel = panel.child(card(list_box));
        }
        SecurityCenterTab::Ledger => {
            let filter_btn = |id: &'static str, label: &'static str, cat: Option<EgressCategory>| {
                let active = state.ledger_filter == cat;
                let cb = on_filter_ledger.clone();
                div()
                    .id(id)
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(p.r_sm)
                    .bg(if active { p.accent_subtle } else { p.subtle_fill })
                    .border_1()
                    .border_color(if active { p.accent } else { p.border_subtle })
                    .text_size(px(11.0))
                    .text_color(if active { p.accent } else { p.text_secondary })
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| cb(this, cat, cx)))
                    .child(label)
            };

            let cb_clear = on_clear_ledger.clone();
            let mut box_div = div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(px(6.0))
                                .child(filter_btn("sc-leg-all", tr(lang, "All", "全部"), None))
                                .child(filter_btn(
                                    "sc-leg-mail",
                                    mail_core::presentation::egress_category_label(
                                        lang,
                                        EgressCategory::MailTransport,
                                    ),
                                    Some(EgressCategory::MailTransport),
                                ))
                                .child(filter_btn(
                                    "sc-leg-oauth",
                                    mail_core::presentation::egress_category_label(
                                        lang,
                                        EgressCategory::OAuth2,
                                    ),
                                    Some(EgressCategory::OAuth2),
                                ))
                                .child(filter_btn(
                                    "sc-leg-img",
                                    mail_core::presentation::egress_category_label(
                                        lang,
                                        EgressCategory::RemoteImageProxy,
                                    ),
                                    Some(EgressCategory::RemoteImageProxy),
                                ))
                                .child(filter_btn(
                                    "sc-leg-dkim",
                                    mail_core::presentation::egress_category_label(
                                        lang,
                                        EgressCategory::ManualDkimDns,
                                    ),
                                    Some(EgressCategory::ManualDkimDns),
                                ))
                                .child(filter_btn(
                                    "sc-leg-upd",
                                    mail_core::presentation::egress_category_label(
                                        lang,
                                        EgressCategory::ManualUpdateCheck,
                                    ),
                                    Some(EgressCategory::ManualUpdateCheck),
                                ))
                                .child(filter_btn(
                                    "sc-leg-backup",
                                    mail_core::presentation::egress_category_label(
                                        lang,
                                        EgressCategory::CloudBackup,
                                    ),
                                    Some(EgressCategory::CloudBackup),
                                ))
                                .child(filter_btn(
                                    "sc-leg-net",
                                    mail_core::presentation::egress_category_label(
                                        lang,
                                        EgressCategory::DnsAndProxy,
                                    ),
                                    Some(EgressCategory::DnsAndProxy),
                                )),
                        )
                        .child(
                            div()
                                .id("sc-leg-clear")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(p.r_md)
                                .bg(p.subtle_fill)
                                .text_size(px(11.5))
                                .text_color(p.text_primary)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| cb_clear(this, cx)))
                                .child(tr(lang, "Clear Ledger", "清空账本")),
                        ),
                );

            let filtered: Vec<&OutboundLedgerEntry> = ledger_entries
                .iter()
                .filter(|e| state.ledger_filter.is_none_or(|c| e.category == c))
                .collect();
            if filtered.is_empty() {
                box_div = box_div.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(p.text_secondary)
                        .child(tr(lang, "0 matching outbound records.", "0 条匹配的外联记录。")),
                );
            } else {
                for e in filtered {
                    box_div = box_div.child(
                        div()
                            .p(px(8.0))
                            .rounded(p.r_sm)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(px(11.5))
                            .text_color(p.text_primary)
                            .child(if lang.is_zh() {
                                format!(
                                    "[{}] {} -> {}（{} 字节，已放行={}）",
                                    mail_core::presentation::egress_category_label(lang, e.category),
                                    e.target_host,
                                    e.reason,
                                    e.bytes_sent,
                                    if e.allowed { "是" } else { "否" }
                                )
                            } else {
                                format!(
                                    "[{}] {} -> {} ({} bytes, allowed={})",
                                    mail_core::presentation::egress_category_label(lang, e.category),
                                    e.target_host,
                                    e.reason,
                                    e.bytes_sent,
                                    e.allowed
                                )
                            }),
                    );
                }
            }
            panel = panel.child(card(box_div));
        }
        SecurityCenterTab::Whitelist => {
            let mut box_div = div().flex().flex_col().gap(px(8.0));
            if whitelist_rules.is_empty() {
                box_div = box_div.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(p.text_secondary)
                        .child(tr(
    lang,
    "No composite (sender + origin) remote image exceptions saved.",
    "尚未保存任何复合（发件人 + 资源来源）远程图片白名单。",
)),
                );
            } else {
                for (idx, rule) in whitelist_rules.iter().enumerate() {
                    let rid = rule.id.clone();
                    let cb_rev = on_revoke_whitelist.clone();
                    let (wbg, wfg, _) = p.badge_colors(BadgeTone::Warning);
                    box_div = box_div.child(
                        div()
                            .p(px(10.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(p.text_primary)
                                            .child(format!(
                                                "{}  +  {}",
                                                rule.sender_key, rule.resource_origin
                                            )),
                                    )
                                    .when(rule.is_shared_cdn, |d| {
                                        d.child(
                                            div()
                                                .px(px(6.0))
                                                .py(px(1.0))
                                                .rounded(p.r_sm)
                                                .bg(wbg)
                                                .text_size(px(10.5))
                                                .text_color(wfg)
                                                .child(tr(
    lang,
    "Shared CDN origin — strictly bound to this sender only",
    "共享 CDN 来源 — 严格仅绑定此发件人",
)),
                                        )
                                    }),
                            )
                            .child({
                                let btn_id = format!("sc-wl-revoke-{idx}");
                                div()
                                    .id(gpui::SharedString::from(btn_id))
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(px(11.0))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cb_rev(this, rid.clone(), cx);
                                    }))
                                    .child(tr(lang, "Revoke", "撤销"))
                            }),
                    );
                }
            }
            panel = panel.child(card(box_div));
        }
        SecurityCenterTab::Engines => {
            let cb_ref = on_refresh_engines.clone();
            let cb_eicar = on_run_eicar.clone();
            let cb_audit = on_export_compliance_audit.clone();
            let pol = &state.enterprise_policy;
            let pol_active = pol.is_active();
            let (pol_bg, pol_fg, pol_bdr) = p.badge_colors(if pol_active {
                BadgeTone::Info
            } else {
                BadgeTone::Neutral
            });
            let eng_tone = if state.probe_pending {
                BadgeTone::Info
            } else if !state.engine_status.available || state.engine_status.outdated {
                BadgeTone::Warning
            } else {
                BadgeTone::Success
            };
            let (ebg, efg, ebdr) = p.badge_colors(eng_tone);

            let mut box_div = div()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .p(px(10.0))
                        .rounded(p.r_md)
                        .bg(ebg)
                        .border_1()
                        .border_color(ebdr)
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .text_color(efg)
                                        .child(if state.probe_pending {
                                            tr(
                                                lang,
                                                "AV Engine: Probing local security engine...",
                                                "杀毒引擎：正在后台检测本地安全引擎...",
                                            )
                                            .to_owned()
                                        } else if lang.is_zh() {
                                            format!(
                                                "杀毒引擎：{}（{}）",
                                                state.engine_status.engine_name,
                                                if !state.engine_status.available {
                                                    "不可用"
                                                } else if state.engine_status.outdated {
                                                    "病毒库已过期"
                                                } else {
                                                    "就绪"
                                                }
                                            )
                                        } else {
                                            format!(
                                                "AV Engine: {} ({})",
                                                state.engine_status.engine_name,
                                                if !state.engine_status.available {
                                                    "Unavailable"
                                                } else if state.engine_status.outdated {
                                                    "Signatures Outdated"
                                                } else {
                                                    "Ready"
                                                }
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(p.text_secondary)
                                        .child(if state.probe_pending {
                                            tr(
                                                lang,
                                                "Probing local security engine in background...",
                                                "正在后台检测本地杀毒引擎与沙箱状态...",
                                            )
                                            .to_owned()
                                        } else {
                                            state.engine_status.detail.clone()
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id("sc-eng-refresh")
                                        .px(px(8.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.chrome)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(px(11.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_ref(this, cx)))
                                        .child(tr(lang, "Re-Probe", "重新探测")),
                                )
                                .child(
                                    div()
                                        .id("sc-eng-eicar")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.accent)
                                        .text_size(px(11.5))
                                        .text_color(p.text_on_accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_eicar(this, cx)))
                                        .child(tr(lang, "Run EICAR Self-Test", "运行 EICAR 自检")),
                                ),
                        ),
                );

            if let Some((tone, msg)) = &state.eicar_self_test_report {
                let (bg, fg, bdr) = p.badge_colors(*tone);
                box_div = box_div.child(
                    div()
                        .p(px(8.0))
                        .rounded(p.r_sm)
                        .bg(bg)
                        .border_1()
                        .border_color(bdr)
                        .text_size(px(11.5))
                        .text_color(fg)
                        .child(msg.clone()),
                );
            }

            box_div = box_div.child(
                div()
                    .text_size(px(12.5))
                    .text_color(p.text_primary)
                    .child(if lang.is_zh() {
                        format!(
                            "系统沙箱审计（{} · {}）",
                            state.sandbox_audit.platform,
                            mail_core::presentation::sandbox_status_label(
                                lang,
                                state.sandbox_audit.overall_status
                            )
                        )
                    } else {
                        format!(
                            "OS Sandbox Audit ({} · {})",
                            state.sandbox_audit.platform,
                            mail_core::presentation::sandbox_status_label(
                                lang,
                                state.sandbox_audit.overall_status
                            )
                        )
                    }),
            );

            for chk in &state.sandbox_audit.checks {
                let (cbg, cfg, cbdr) = p.badge_colors(if chk.passed {
                    BadgeTone::Success
                } else {
                    BadgeTone::Warning
                });
                box_div = box_div.child(
                    div()
                        .p(px(8.0))
                        .rounded(p.r_sm)
                        .bg(cbg)
                        .border_1()
                        .border_color(cbdr)
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cfg)
                                .child(format!(
                                    "[{}] {}",
                                    if chk.passed {
                                        tr(lang, "PASS", "通过")
                                    } else {
                                        tr(lang, "FAIL-CLOSED", "安全降级")
                                    },
                                    chk.name
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(p.text_secondary)
                                .child(chk.detail.clone()),
                        ),
                );
            }

            box_div = box_div.child(
                div()
                    .p(px(10.0))
                    .rounded(p.r_md)
                    .bg(pol_bg)
                    .border_1()
                    .border_color(pol_bdr)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(pol_fg)
                                            .child(if pol_active {
                                                tr(
                                                    lang,
                                                    "Enterprise Policy: Enforced (Read-Only TOML)",
                                                    "企业策略：强制生效（只读 TOML）",
                                                )
                                                .to_owned()
                                            } else {
                                                tr(
                                                    lang,
                                                    "Enterprise Policy: Personal Defaults (Unlocked)",
                                                    "企业策略：个人默认（未锁定）",
                                                )
                                                .to_owned()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(p.text_secondary)
                                            .child(if lang.is_zh() {
                                                format!(
                                                    "来源：{} · 锁定禁止远图：{} · 禁止取证导出：{} · 强制端到端加密域名：{} · 附件上限：{} MiB",
                                                    pol.policy_source.as_deref().unwrap_or("无"),
                                                    if pol.lock_remote_content_blocked { "是" } else { "否" },
                                                    if pol.forbid_forensic_quarantine_export { "是" } else { "否" },
                                                    if pol.require_e2ee_for_domains.is_empty() {
                                                        "无".to_owned()
                                                    } else {
                                                        pol.require_e2ee_for_domains.join(", ")
                                                    },
                                                    pol.max_attachment_size_mb
                                                )
                                            } else {
                                                format!(
                                                    "Source: {} · Remote Images Locked: {} · Forensic Export Forbidden: {} · E2EE Domains: {} · Max Attach: {} MiB",
                                                    pol.policy_source.as_deref().unwrap_or("none"),
                                                    if pol.lock_remote_content_blocked { "YES" } else { "no" },
                                                    if pol.forbid_forensic_quarantine_export { "YES" } else { "no" },
                                                    if pol.require_e2ee_for_domains.is_empty() {
                                                        "none".to_owned()
                                                    } else {
                                                        pol.require_e2ee_for_domains.join(", ")
                                                    },
                                                    pol.max_attachment_size_mb
                                                )
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .id("sc-export-compliance-audit")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(p.r_md)
                                    .bg(p.chrome)
                                    .border_1()
                                    .border_color(p.border_subtle)
                                    .text_size(px(11.5))
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cb_audit(this, cx);
                                    }))
                                    .child(tr(lang, "Export Compliance Audit (JSON)", "导出合规审计 (JSON)")),
                            ),
                    ),
            );

            panel = panel.child(card(box_div));
        }
        SecurityCenterTab::Keys => {
            let cb_gen = on_generate_pgp_key.clone();
            let cb_imp_clip = on_import_pgp_clipboard.clone();
            let cb_imp_sample = on_import_sample_peer_pgp.clone();
            let (ok_bg, ok_fg, ok_bdr) = p.badge_colors(BadgeTone::Success);
            let (info_bg, info_fg, info_bdr) = p.badge_colors(BadgeTone::Info);

            let mut keys_box = div()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(p.text_secondary)
                                .child(tr(
    lang,
    "X25519 + Ed25519 OpenPGP Keyring · SQLCipher + ChaCha20Poly1305 Sealed Private Keys",
    "X25519 + Ed25519 OpenPGP 密钥环 · SQLCipher + ChaCha20Poly1305 密封私钥",
)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id("sc-keys-gen")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.accent)
                                        .text_size(px(11.5))
                                        .text_color(p.text_on_accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_gen(this, cx)))
                                        .child(tr(lang, "Generate Account Key", "生成账户密钥")),
                                )
                                .child(
                                    div()
                                        .id("sc-keys-import-clip")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.chrome)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(px(11.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_imp_clip(this, cx)))
                                        .child(tr(lang, "Import Clipboard Armor", "从剪贴板导入 Armor")),
                                )
                                .when(cfg!(debug_assertions), |d| {
                                    d.child(
                                    div()
                                        .id("sc-keys-import-sample")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(px(11.5))
                                        .text_color(p.text_secondary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_imp_sample(this, cx)))
                                        .child(tr(lang, "Import Test Peer Key", "导入测试对端公钥")),
                                    )
                                }),
                        ),
                );

            if let Some((tone, note)) = pgp_key_note {
                let (nbg, nfg, nbdr) = p.badge_colors(*tone);
                keys_box = keys_box.child(
                    div()
                        .p(px(8.0))
                        .rounded(p.r_sm)
                        .bg(nbg)
                        .border_1()
                        .border_color(nbdr)
                        .text_size(px(11.5))
                        .text_color(nfg)
                        .child(note.clone()),
                );
            }

            if pgp_keys.is_empty() {
                keys_box = keys_box.child(
                    div()
                        .text_size(px(12.5))
                        .text_color(p.text_secondary)
                        .child(tr(
    lang,
    "No OpenPGP keys stored yet. Generate an account key or import a contact's ASCII-armored public key.",
    "暂无 OpenPGP 密钥。可生成账户密钥或导入联系人的 ASCII-armored 公钥。",
)),
                );
            } else {
                for (idx, k) in pgp_keys.iter().enumerate() {
                    let pub_copy = k.public_key_armor.clone();
                    let del_id = k.id.clone();
                    let cb_copy = on_copy_pgp_pub.clone();
                    let cb_del = on_delete_pgp_key.clone();
                    let (tbg, tfg, tbdr) = if k.has_private_key {
                        (ok_bg, ok_fg, ok_bdr)
                    } else {
                        (info_bg, info_fg, info_bdr)
                    };
                    keys_box = keys_box.child(
                        div()
                            .p(px(10.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(p.r_sm)
                                                    .bg(tbg)
                                                    .border_1()
                                                    .border_color(tbdr)
                                                    .text_size(px(10.5))
                                                    .text_color(tfg)
                                                    .child(if k.has_private_key {
                                                        tr(lang, "PRIVATE + PUBLIC", "私钥 + 公钥")
                                                    } else {
                                                        tr(lang, "CONTACT PUBLIC", "联系人公钥")
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(p.text_primary)
                                                    .child(k.email.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(p.text_secondary)
                                            .child(format!(
                                                "{} · FPR {}",
                                                k.algorithm,
                                                &k.fingerprint_hex[..k.fingerprint_hex.len().min(32)]
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id(gpui::SharedString::from(format!("sc-key-copy-{idx}")))
                                            .px(px(8.0))
                                            .py(px(4.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(px(11.0))
                                            .text_color(p.accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cb_copy(this, pub_copy.clone(), cx);
                                            }))
                                            .child(tr(lang, "Copy Public", "复制公钥")),
                                    )
                                    .child(
                                        div()
                                            .id(gpui::SharedString::from(format!("sc-key-del-{idx}")))
                                            .px(px(8.0))
                                            .py(px(4.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(px(11.0))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cb_del(this, del_id.clone(), cx);
                                            }))
                                            .child(tr(lang, "Delete", "删除")),
                                    ),
                            ),
                    );
                }
            }
            panel = panel.child(card(keys_box));

            let cb_sm_gen = on_generate_smime_cert.clone();
            let cb_sm_clip = on_import_smime_clipboard.clone();
            let cb_sm_sample = on_import_sample_peer_smime.clone();
            let mut smime_box = div()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(p.text_secondary)
                                .child(tr(
    lang,
    "S/MIME 4.0 X.509 Certificates (Ed25519 + X25519 CMS AuthEnvelopedData)",
    "S/MIME 4.0 X.509 证书（Ed25519 + X25519 CMS 认证信封）",
)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .id("sc-smime-gen")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.accent)
                                        .text_size(px(11.5))
                                        .text_color(p.text_on_accent)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_sm_gen(this, cx)))
                                        .child(tr(lang, "Generate S/MIME Cert", "生成 S/MIME 证书")),
                                )
                                .child(
                                    div()
                                        .id("sc-smime-import-clip")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.chrome)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(px(11.5))
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_sm_clip(this, cx)))
                                        .child(tr(lang, "Import Clipboard PEM", "从剪贴板导入 PEM")),
                                )
                                .when(cfg!(debug_assertions), |d| {
                                    d.child(
                                    div()
                                        .id("sc-smime-import-sample")
                                        .px(px(10.0))
                                        .py(px(4.0))
                                        .rounded(p.r_md)
                                        .bg(p.subtle_fill)
                                        .border_1()
                                        .border_color(p.border_subtle)
                                        .text_size(px(11.5))
                                        .text_color(p.text_secondary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| cb_sm_sample(this, cx)))
                                        .child(tr(lang, "Import Test Peer Cert", "导入测试对端证书")),
                                    )
                                }),
                        ),
                );
            if smime_certs.is_empty() {
                smime_box = smime_box.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(p.text_secondary)
                        .child(tr(lang, "No S/MIME certificates stored yet.", "暂无 S/MIME 证书。")),
                );
            } else {
                for (idx, c) in smime_certs.iter().enumerate() {
                    let pem_copy = c.cert_pem.clone();
                    let del_id = c.id.clone();
                    let cb_copy = on_copy_smime_pem.clone();
                    let cb_del = on_delete_smime_cert.clone();
                    let (tbg, tfg, tbdr) = if c.has_private_key {
                        (ok_bg, ok_fg, ok_bdr)
                    } else {
                        (info_bg, info_fg, info_bdr)
                    };
                    smime_box = smime_box.child(
                        div()
                            .p(px(10.0))
                            .rounded(p.r_md)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(p.r_sm)
                                                    .bg(tbg)
                                                    .border_1()
                                                    .border_color(tbdr)
                                                    .text_size(px(10.5))
                                                    .text_color(tfg)
                                                    .child(if c.has_private_key {
                                                        tr(lang, "OWN CERT + KEY", "本机证书 + 私钥")
                                                    } else {
                                                        tr(lang, "PEER CERT", "对端证书")
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .text_color(p.text_primary)
                                                    .child(format!("{} ({})", c.email, c.subject_cn)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(p.text_secondary)
                                            .child(format!(
                                                "{} · SHA-256 {}",
                                                c.algorithm,
                                                &c.fingerprint_sha256[..c.fingerprint_sha256.len().min(32)]
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id(gpui::SharedString::from(format!("sc-smime-copy-{idx}")))
                                            .px(px(8.0))
                                            .py(px(4.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(px(11.0))
                                            .text_color(p.accent)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cb_copy(this, pem_copy.clone(), cx);
                                            }))
                                            .child(tr(lang, "Copy PEM", "复制 PEM")),
                                    )
                                    .child(
                                        div()
                                            .id(gpui::SharedString::from(format!("sc-smime-del-{idx}")))
                                            .px(px(8.0))
                                            .py(px(4.0))
                                            .rounded(p.r_sm)
                                            .bg(p.subtle_fill)
                                            .text_size(px(11.0))
                                            .text_color(p.text_secondary)
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cb_del(this, del_id.clone(), cx);
                                            }))
                                            .child(tr(lang, "Delete", "删除")),
                                    ),
                            ),
                    );
                }
            }
            panel = panel.child(card(smime_box));

            let cb_reset_spam = on_reset_spam_model.clone();
            panel = panel.child(card(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(p.text_primary)
                                    .child(tr(
    lang,
    "Local Adaptive Bayesian Spam Filter (Zero Egress · Decoupled from AV)",
    "本地自适应贝叶斯反垃圾引擎（零外联 · 与杀毒引擎解耦）",
)),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(p.text_secondary)
                                    .child(if lang.is_zh() {
                                        format!(
                                            "已训练文档：{} 垃圾 / {} 正常 · 词表：{} 个词元",
                                            spam_stats.total_spam_docs,
                                            spam_stats.total_ham_docs,
                                            spam_stats.vocab_size
                                        )
                                    } else {
                                        format!(
                                            "Trained Docs: {} Spam / {} Ham · Vocabulary: {} tokens",
                                            spam_stats.total_spam_docs,
                                            spam_stats.total_ham_docs,
                                            spam_stats.vocab_size
                                        )
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("sc-spam-reset")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(p.r_md)
                            .bg(p.subtle_fill)
                            .border_1()
                            .border_color(p.border_subtle)
                            .text_size(px(11.5))
                            .text_color(p.text_primary)
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| cb_reset_spam(this, cx)))
                            .child(tr(lang, "Reset Spam Model", "重置反垃圾模型")),
                    ),
            ));

            let cb_add_rule = on_add_spam_rule.clone();
            let mut rules_box = div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(p.text_primary)
                        .child(tr(
    lang,
    "Deterministic Spam Allow / Block Rules (Sender or Domain)",
    "确定性垃圾邮件白/黑名单规则（按发件人或域名）",
)),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .children([
                            (SpamRuleKind::BlockSender, "sr-kind-bs"),
                            (SpamRuleKind::BlockDomain, "sr-kind-bd"),
                            (SpamRuleKind::AllowSender, "sr-kind-as"),
                            (SpamRuleKind::AllowDomain, "sr-kind-ad"),
                        ].map(|(kind, id)| {
                            let lbl = mail_core::presentation::spam_rule_kind_label(lang, kind);
                            let active = spam_rule_kind == kind;
                            let cb_k = on_set_spam_rule_kind.clone();
                            div()
                                .id(id)
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(p.r_sm)
                                .bg(if active { p.selected } else { p.subtle_fill })
                                .border_1()
                                .border_color(if active { p.accent } else { p.border_subtle })
                                .text_size(px(11.0))
                                .text_color(if active { p.accent } else { p.text_primary })
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _, cx| cb_k(this, kind, cx)))
                                .child(lbl)
                        })),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("sc-spam-rule-input")
                                .flex_1()
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(p.r_md)
                                .bg(p.list)
                                .border_1()
                                .border_color(p.border_subtle)
                                .child(Input::new(spam_rule_input).small().appearance(false).bordered(false)),
                        )
                        .child(
                            div()
                                .id("sc-spam-rule-add")
                                .px(px(10.0))
                                .py(px(5.0))
                                .rounded(p.r_md)
                                .bg(p.accent)
                                .text_size(px(11.5))
                                .text_color(p.text_on_accent)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, win, cx| {
                                    cb_add_rule(this, win, cx)
                                }))
                                .child(tr(lang, "Add Rule", "添加规则")),
                        ),
                );
            if spam_rules.is_empty() {
                rules_box = rules_box.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(p.text_secondary)
                        .child(tr(lang, "No allow/block spam rules configured yet.", "尚未配置任何反垃圾白/黑名单规则。")),
                );
            } else {
                for (r_idx, rule) in spam_rules.iter().enumerate() {
                    let is_allow = matches!(
                        rule.kind,
                        SpamRuleKind::AllowSender | SpamRuleKind::AllowDomain
                    );
                    let (rbg, rfg, rbdr) = p.badge_colors(if is_allow {
                        BadgeTone::Info
                    } else {
                        BadgeTone::Warning
                    });
                    let rid = rule.id.clone();
                    let cb_del = on_delete_spam_rule.clone();
                    rules_box = rules_box.child(
                        div()
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(p.r_sm)
                            .bg(p.list)
                            .border_1()
                            .border_color(p.border_subtle)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(p.r_sm)
                                            .bg(rbg)
                                            .border_1()
                                            .border_color(rbdr)
                                            .text_size(px(10.5))
                                            .text_color(rfg)
                                            .child(mail_core::presentation::spam_rule_kind_label(
                                                lang, rule.kind,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(p.text_primary)
                                            .child(rule.pattern.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .id(("sc-spam-rule-del", r_idx))
                                    .px(px(8.0))
                                    .py(px(2.0))
                                    .rounded(p.r_sm)
                                    .bg(p.subtle_fill)
                                    .text_size(px(11.0))
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cb_del(this, rid.clone(), cx);
                                    }))
                                    .child(tr(lang, "Delete", "删除")),
                            ),
                    );
                }
            }
            panel = panel.child(card(rules_box));
        }
    }

    panel.into_any_element()
}
