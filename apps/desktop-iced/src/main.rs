//! Pure-CPU software-rendered Iced desktop entrypoint (`tmail-desktop-iced`)
//! for GPU-less VMs, Qubes OS, and legacy hardware (`ui_design_plan_v1.1.md` §12).

#![forbid(unsafe_code)]

mod gallery;
mod shell;
mod theme;

use mail_app_host::storage_bridge;
use mail_app_host::worker_client::{RenderJobInput, WorkerSupervisor};
use mail_core::PixelFormat;
use mail_core::presentation::tokens::LAYOUT;
use shell::TmailIced;

fn main() -> iced::Result {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--self-check") {
        println!("{}", run_self_check());
        return Ok(());
    }
    if args.iter().any(|a| a == "--diag-live") {
        std::process::exit(run_live_diagnostics());
    }

    let initial_gallery = args.iter().any(|a| a == "--gallery");
    let cli_high_contrast = args.iter().any(|a| a == "--high-contrast");
    let smoke_exit_ms = parse_smoke_exit_ms(&args);
    let requested_size = parse_window_size(&args);

    let vault = match storage_bridge::LocalMailVault::open_default() {
        Ok(v) => v,
        Err(err) => {
            eprintln!("Tmail Encrypted Vault Initialization Failed: {err}");
            std::process::exit(2);
        }
    };

    let (win_w, win_h) = requested_size.unwrap_or((1280.0, 820.0));
    iced::application("Tmail (Software CPU / Iced)", TmailIced::update, TmailIced::view)
        .theme(TmailIced::theme)
        .subscription(TmailIced::subscription)
        .window_size((win_w, win_h))
        .run_with(move || TmailIced::new(initial_gallery, cli_high_contrast, smoke_exit_ms, vault))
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

fn run_self_check() -> String {
    let probe = mail_platform::SandboxCapabilities::probe();
    format!(
        "tmail-desktop-iced self-check OK (renderer=tiny-skia-cpu, pixel_format=Rgba8, sandbox={:?}, detail={})",
        probe.status, probe.detail
    )
}

fn run_live_diagnostics() -> i32 {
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
    let sandbox_audit = vault.probe_sandbox_audit();
    let engine_status = vault.probe_security_engine_status();

    let mut supervisor = WorkerSupervisor::discover();
    let sample_eml = b"From: diag@tmail.invalid\r\nSubject: Tmail Iced Diag\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Iced CPU diag</p></body></html>";
    let worker_res = supervisor.render_message_with_format(
        &RenderJobInput {
            account_id: "diag-acct",
            message_id: "diag-msg-1",
            subject_hint: "Tmail Iced Diag",
            sender_hint: "diag@tmail.invalid",
            plain_fallback: "Iced CPU diag",
            raw_eml: sample_eml,
            viewport_width_px: 720,
            scale_factor_milli: 1000,
            allow_remote_content: false,
            resolved_remote_images: &std::collections::HashMap::new(),
            dark_mode_adapt: false,
        },
        PixelFormat::Rgba8,
    );

    let summary = serde_json::json!({
        "frontend": "tmail-desktop-iced (pure-CPU tiny-skia)",
        "vault_mode": vault.posture.mode_label,
        "accounts_count": accounts.len(),
        "configured_endpoint_accounts": configured_eps.len(),
        "egress_ledger_count": ledger.len(),
        "sandbox_audit_platform": sandbox_audit.platform,
        "sandbox_audit_status": format!("{:?}", sandbox_audit.overall_status),
        "worker_sandbox": format!("{:?}", worker_res.sandbox),
        "worker_pixel_format": format!("{:?}", worker_res.stage2.pixel_format),
        "worker_tiles": worker_res.tiles.len(),
        "av_engine": engine_status.engine_name,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".to_owned())
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::IcedPalette;

    #[test]
    fn cli_parsers_and_palette_tokens_work() {
        let args = vec![
            "--gallery".to_owned(),
            "--smoke-exit-ms=1200".to_owned(),
            "--window-size=1440x900".to_owned(),
        ];
        assert_eq!(parse_smoke_exit_ms(&args), Some(1200));
        assert_eq!(parse_window_size(&args), Some((1440.0, 900.0)));
        assert!(run_self_check().contains("tiny-skia-cpu"));

        let light = IcedPalette::default_light();
        let dark = IcedPalette::from_config(true, false, 10.0);
        let hc = IcedPalette::from_config(false, true, 0.0);
        assert_ne!(light.reader, dark.reader);
        assert_eq!(hc.r_md, 0.0);
    }
}
