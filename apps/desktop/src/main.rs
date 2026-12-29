//! Desktop shell entrypoint: Phase 1 encrypted SQLCipher shell + `--gallery` + `--self-check`
//! + native GPU fallback diagnostic when hardware/software Vulkan/D3D11 init fails.

#![forbid(unsafe_code)]
#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

mod account_wizard;
mod calendar_view;
mod command_palette;
mod composer;
mod composer_window;
mod contacts_view;
mod gallery;
mod icons;
mod pim_ui;
mod security_center;
mod settings_view;
mod shell;
mod tasks_view;
mod theme;
mod vault_unlock;
mod worker_client;

use mail_app_host::storage_bridge;
use vault_unlock::{VaultGateHost, VaultGateOptions};

use gpui::{Bounds, WindowBounds, WindowOptions, point, px, size};
use gpui_component::TitleBar;
use mail_core::domain::{
    WindowStartupMode, clamp_window_height_px, clamp_window_width_px,
    window_rect_visible_on_displays,
};
use mail_core::presentation::tokens::LAYOUT;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--self-check") {
        println!("{}", run_self_check());
        return;
    }
    if args.iter().any(|a| a == "--diag-live") {
        std::process::exit(run_live_diagnostics());
    }

    let initial_gallery = args.iter().any(|a| a == "--gallery");
    let cli_high_contrast = args.iter().any(|a| a == "--high-contrast");
    let smoke_exit_ms = parse_smoke_exit_ms(&args);
    let requested_size = parse_window_size(&args);

    // Apply any queued pre-vault atomic factory reset or backup restore before SQLCipher opens.
    let pre_vault_note = mail_platform::bootstrap::apply_pending_bootstrap_ops(
        &mail_platform::keyring::PlatformKeyring,
        mail_storage::crypto::KEYRING_SERVICE,
        mail_storage::crypto::KEYRING_ACCOUNT,
    );
    let boot_cfg = mail_platform::bootstrap::load_bootstrap_config();
    let _ = mail_core::app_log::init_or_reconfigure_logger(
        mail_platform::bootstrap::to_app_log_config(&boot_cfg),
    );
    mail_core::app_log::install_panic_hook();
    match pre_vault_note {
        Ok(Some(note)) => mail_core::app_log::log_info("bootstrap", &note),
        Ok(None) => {}
        Err(err) => {
            mail_core::app_log::log_error("bootstrap", &err);
            mail_platform::show_native_gpu_diagnostic(
                "Tmail Startup Maintenance Error",
                &format!("Queued restore/reset operation encountered an error: {err}"),
            );
        }
    }

    let startup_state = match storage_bridge::LocalMailVault::probe_startup_state() {
        Ok(s) => s,
        Err(err) => {
            mail_platform::show_native_gpu_diagnostic(
                "Tmail Encrypted Vault Probe Failed",
                &format!("Unable to inspect SQLCipher vault metadata: {err}"),
            );
            std::process::exit(2);
        }
    };

    let (initial_vault, startup_settings) = match startup_state {
        storage_bridge::VaultStartupState::ReadyAutoUnlock => {
            let v = match storage_bridge::LocalMailVault::open_default() {
                Ok(v) => v,
                Err(err) => {
                    mail_platform::show_native_gpu_diagnostic(
                        "Tmail Encrypted Vault Initialization Failed",
                        &format!("Unable to unlock SQLCipher local vault: {err}"),
                    );
                    std::process::exit(2);
                }
            };
            let s = v.load_settings();
            (Some(v), s)
        }
        storage_bridge::VaultStartupState::NeedsMasterPassword => {
            let mut s = mail_core::domain::AppSettingsRecord::default();
            if let Some(sys_dark) = mail_platform::detect_system_dark_mode() {
                s.dark_mode = sys_dark;
            }
            (None, s)
        }
    };

    let app = match catch_unwind(AssertUnwindSafe(|| {
        gpui_platform::application().with_assets(icons::TmailAssets)
    })) {
        Ok(app) => app,
        Err(_) => {
            mail_platform::show_native_gpu_diagnostic(
                "Tmail Graphics Platform Unavailable",
                "Failed to initialize native display/GPU platform. Verify graphics drivers or run the pure-CPU software-rendered fallback `tmail-desktop-iced`.",
            );
            std::process::exit(1);
        }
    };

    app.run(move |cx| {
        gpui_component::init(cx);
        theme::apply_theme_config_scaled(
            startup_settings.dark_mode,
            startup_settings.high_contrast || cli_high_contrast,
            f32::from(startup_settings.radius_base),
            startup_settings.ui_zoom_percent,
            None,
            cx,
        );

        let (win_w, win_h) = requested_size.unwrap_or((
            f32::from(clamp_window_width_px(startup_settings.window_width_px)),
            f32::from(clamp_window_height_px(startup_settings.window_height_px)),
        ));
        let persist_window_bounds = requested_size.is_none() && smoke_exit_ms.is_none();
        let display_rects: Vec<(i32, i32, i32, i32)> = cx
            .displays()
            .into_iter()
            .map(|d| {
                let b = d.bounds();
                let ox: f32 = b.origin.x.into();
                let oy: f32 = b.origin.y.into();
                let bw: f32 = b.size.width.into();
                let bh: f32 = b.size.height.into();
                (
                    ox.round() as i32,
                    oy.round() as i32,
                    bw.round() as i32,
                    bh.round() as i32,
                )
            })
            .collect();
        let saved_restore_bounds = match (startup_settings.window_x_px, startup_settings.window_y_px)
        {
            (Some(sx), Some(sy))
                if window_rect_visible_on_displays(
                    sx,
                    sy,
                    win_w.round() as u16,
                    win_h.round() as u16,
                    &display_rects,
                ) =>
            {
                Bounds::new(point(px(sx as f32), px(sy as f32)), size(px(win_w), px(win_h)))
            }
            _ => Bounds::centered(None, size(px(win_w), px(win_h)), cx),
        };
        let window_bounds = Some(if requested_size.is_some() || smoke_exit_ms.is_some() {
            WindowBounds::Windowed(Bounds::centered(None, size(px(win_w), px(win_h)), cx))
        } else {
            match startup_settings.window_startup_mode {
                WindowStartupMode::DefaultSize => WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1280.0), px(820.0)),
                    cx,
                )),
                WindowStartupMode::AlwaysMaximized => WindowBounds::Maximized(saved_restore_bounds),
                WindowStartupMode::RememberLast => {
                    if startup_settings.window_maximized {
                        WindowBounds::Maximized(saved_restore_bounds)
                    } else {
                        WindowBounds::Windowed(saved_restore_bounds)
                    }
                }
            }
        });

        let mut base_opts = if startup_settings.use_system_titlebar {
            WindowOptions::default()
        } else {
            TitleBar::window_options()
        };
        let tb = base_opts.titlebar.get_or_insert_with(Default::default);
        tb.title = Some("Tmail".into());
        let options = WindowOptions {
            window_bounds,
            window_min_size: Some(size(
                px(f32::from(LAYOUT.min_window_width)),
                px(f32::from(LAYOUT.min_window_height)),
            )),
            app_id: Some("tmail-desktop".to_owned()),
            ..base_opts
        };

        let gate_opts = VaultGateOptions {
            initial_gallery,
            cli_high_contrast,
            persist_window_bounds,
        };
        let open_res = cx.open_window(options, move |window, cx| match initial_vault {
            Some(v) => VaultGateHost::build_root_unlocked(gate_opts, v, window, cx),
            None => VaultGateHost::build_root_locked(gate_opts, window, cx),
        });
        if let Err(err) = open_res {
            mail_platform::show_native_gpu_diagnostic(
                "Tmail Graphics Initialization Failed",
                &format!(
                    "Unable to initialize GPU rendering surface: {err:#}. Verify Vulkan/Direct3D drivers or launch the pure-CPU software-rendered `tmail-desktop-iced` binary."
                ),
            );
            std::process::exit(1);
        }

        if let Some(delay_ms) = smoke_exit_ms {
            cx.spawn(async move |cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(delay_ms))
                    .await;
                cx.update(|cx| cx.quit());
            })
            .detach();
        }
    });
}

fn parse_smoke_exit_ms(args: &[String]) -> Option<u64> {
    args.iter().find_map(|arg| {
        arg.strip_prefix("--smoke-exit-ms=")
            .and_then(|v| v.parse::<u64>().ok())
    })
}

fn parse_window_size(args: &[String]) -> Option<(f32, f32)> {
    args.iter().find_map(|arg| {
        let spec = arg.strip_prefix("--window-size=")?;
        let (w_str, h_str) = spec.split_once('x').or_else(|| spec.split_once('X'))?;
        let w = w_str
            .trim()
            .parse::<f32>()
            .ok()?
            .max(f32::from(LAYOUT.min_window_width));
        let h = h_str
            .trim()
            .parse::<f32>()
            .ok()?
            .max(f32::from(LAYOUT.min_window_height));
        Some((w, h))
    })
}

fn run_live_diagnostics() -> i32 {
    if matches!(
        storage_bridge::LocalMailVault::probe_startup_state(),
        Ok(storage_bridge::VaultStartupState::NeedsMasterPassword)
    ) {
        let sandbox_probe = mail_platform::SandboxCapabilities::probe();
        let summary = serde_json::json!({
            "vault_locked": true,
            "vault_mode": "Vault: Argon2id (Locked PW)",
            "vault_detail": "Locked by user Master Password; awaiting interactive GPUI Vault Unlock Gate",
            "egress_ledger_count": 0,
            "host_sandbox_probe": format!("{:?}", sandbox_probe.status),
        });
        println!(
            "Tmail Live Diagnostics:\n{}",
            serde_json::to_string_pretty(&summary).unwrap_or_default()
        );
        return 0;
    }
    let vault = match storage_bridge::LocalMailVault::open_default() {
        Ok(v) => v,
        Err(err) => {
            eprintln!("LIVE_DIAG FAIL stage=vault error={err}");
            return 2;
        }
    };
    let accounts = vault.list_accounts().unwrap_or_default();
    let configured_eps = vault.list_configured_endpoint_account_ids();
    let ledger = vault.recent_ledger_entries(100).unwrap_or_default();
    let sandbox_probe = mail_platform::SandboxCapabilities::probe();
    let sandbox_audit = vault.probe_sandbox_audit();
    let engine_status = vault.probe_security_engine_status();
    let eicar_report = vault.run_eicar_self_test();

    let mut supervisor = worker_client::WorkerSupervisor::discover();
    let sample_eml = b"From: diag@tmail.invalid\r\nSubject: Tmail Live Diag\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Tmail live diag</p></body></html>";
    let worker_res = supervisor.render_message(&worker_client::RenderJobInput {
        account_id: "diag-acct",
        message_id: "diag-msg-1",
        subject_hint: "Tmail Live Diag",
        sender_hint: "diag@tmail.invalid",
        plain_fallback: "Tmail live diag",
        raw_eml: sample_eml,
        viewport_width_px: 720,
        scale_factor_milli: 1000,
        allow_remote_content: false,
        resolved_remote_images: &std::collections::HashMap::new(),
        dark_mode_adapt: false,
    });

    let audit_checks: Vec<serde_json::Value> = sandbox_audit
        .checks
        .iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "passed": c.passed,
                "detail": c.detail,
            })
        })
        .collect();

    let summary = serde_json::json!({
        "vault_mode": vault.posture.mode_label,
        "vault_detail": vault.posture.detail,
        "accounts_count": accounts.len(),
        "configured_endpoint_accounts": configured_eps.len(),
        "egress_ledger_count": ledger.len(),
        "host_sandbox_probe": format!("{:?}", sandbox_probe.status),
        "sandbox_audit_platform": sandbox_audit.platform,
        "sandbox_audit_status": format!("{:?}", sandbox_audit.overall_status),
        "sandbox_audit_checks": audit_checks,
        "worker_sandbox": format!("{:?}", worker_res.sandbox),
        "worker_sandbox_detail": worker_res.sandbox_detail,
        "worker_stage2": format!("{:?}", worker_res.stage2.stage),
        "worker_tiles": worker_res.tiles.len(),
        "worker_error": worker_res.worker_error,
        "av_engine": engine_status.engine_name,
        "av_available": engine_status.available,
        "av_signature_version": engine_status.signature_version,
        "av_detail": engine_status.detail,
        "eicar_state": format!("{:?}", eicar_report.state),
        "eicar_threat": eicar_report.threat_name,
        "eicar_detail": eicar_report.detail,
    });
    println!(
        "Tmail Live Diagnostics:\n{}",
        serde_json::to_string_pretty(&summary).unwrap_or_default()
    );
    0
}

fn run_self_check() -> String {
    let egress = mail_core::EgressCategory::MailTransport;
    let badge = mail_core::presentation::StatusBadge::from(mail_core::ScanState::Unscanned);
    let outbound = mail_protocol::AnonymousOutboundPolicy::default();
    let sent_policy = mail_protocol::default_sent_policy("gmail");
    let tokens = mail_storage::cjk_bigram_tokens("Tmail测试");
    let route = mail_security::route_by_magic_bytes(b"PK\x03\x04");
    let caps = mail_platform::SandboxCapabilities::probe();
    format!(
        "egress={:?} badge={:?} outbound={:?} sent={:?} tokens={} route={:?} sandbox={:?} detail={:?}",
        egress,
        badge,
        outbound,
        sent_policy,
        tokens.len(),
        route,
        caps.status,
        caps.detail
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn self_check_exercises_all_five_crates() {
        let report = super::run_self_check();
        assert!(report.contains("egress="));
        assert!(report.contains("badge="));
        assert!(report.contains("outbound="));
        assert!(report.contains("sent="));
        assert!(report.contains("tokens="));
        assert!(report.contains("route="));
        assert!(report.contains("sandbox="));
        assert!(report.contains("detail="));
    }

    #[test]
    fn parses_smoke_exit_flag() {
        let args = vec![
            "--gallery".to_owned(),
            "--smoke-exit-ms=250".to_owned(),
            "--window-size=720x520".to_owned(),
        ];
        assert_eq!(super::parse_smoke_exit_ms(&args), Some(250));
        assert_eq!(super::parse_window_size(&args), Some((720.0, 520.0)));
    }
}
