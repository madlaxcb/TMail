//! Phase 0 cross-crate & subprocess integration tests verifying Stage 1 MIME
//! decoding, Fail-Closed sandbox fallback, Stage 2 CPU tile rendering, and Linux seccomp.

use mail_core::ipc::{
    PdfPreviewRequest, RenderRequest, WorkerPdfPreviewEnvelope, WorkerStage1Envelope,
    WorkerStage2Envelope,
};
use mail_core::{EscapeHatchReason, PixelFormat, RenderStage, SandboxStatus, ScanState};
use mail_renderer::pipeline::{extract_stage1, render_stage2_tiles};
use mail_renderer::PreScanLimits;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

fn fixture_bytes(name: &str) -> Vec<u8> {
    let root = env!("CARGO_MANIFEST_DIR");
    let path = std::path::Path::new(root)
        .join("../../tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()))
}

#[test]
fn corpus_stage1_and_stage2_cover_cjk_gbk_table_and_phishing() {
    // 1. Mixed CJK + remote tracker count
    let cjk = fixture_bytes("01-standard-cjk.eml");
    let s1_cjk = extract_stage1(1, &cjk);
    assert!(s1_cjk.summary.plain_text.contains("简体中文"));
    assert!(s1_cjk.summary.plain_text.contains("日本語テスト"));
    assert_eq!(s1_cjk.summary.remote_resource_count, 1);

    let html_cjk = s1_cjk.html_body.as_deref().expect("html body");
    let s2_cjk = render_stage2_tiles(
        1,
        SandboxStatus::Enforced,
        html_cjk,
        640,
        1000,
        PixelFormat::Bgra8,
        false,
    );
    assert_eq!(s2_cjk.result.stage, RenderStage::SanitizedHtmlTiles);
    assert!(!s2_cjk.result.tiles.is_empty());

    // 2. GBK decoding without U+FFFD replacement chars
    let gbk = fixture_bytes("02-gbk-chinese.eml");
    let s1_gbk = extract_stage1(2, &gbk);
    assert!(s1_gbk.summary.plain_text.contains("中文测试"));
    assert!(!s1_gbk.summary.plain_text.contains('\u{FFFD}'));

    // 3. Complex table + script/import/fixed-position stripping
    let tbl = fixture_bytes("03-complex-table.eml");
    let s1_tbl = extract_stage1(3, &tbl);
    let tbl_html = s1_tbl.html_body.as_deref().expect("table html");
    let sanitized = mail_renderer::sanitize::sanitize_email_html(tbl_html, false);
    assert!(!sanitized.html.contains("<script"));
    assert!(!sanitized.html.contains("@import"));
    assert!(!sanitized.html.contains("position:fixed"));
    let s2_tbl = render_stage2_tiles(
        3,
        SandboxStatus::Enforced,
        tbl_html,
        640,
        1000,
        PixelFormat::Bgra8,
        false,
    );
    assert_eq!(s2_tbl.result.stage, RenderStage::SanitizedHtmlTiles);
    assert!(!s2_tbl.pixel_buffer.is_empty());

    // 4. Deep-nesting poison email aborts in pre-scan before Blitz layout
    let depth = PreScanLimits::MAX_NESTING_DEPTH + 12;
    let poison_html = format!("<html><body>{}{}</body></html>", "<div>".repeat(depth), "</div>".repeat(depth));
    let s2_poison = render_stage2_tiles(
        4,
        SandboxStatus::Enforced,
        &poison_html,
        640,
        1000,
        PixelFormat::Bgra8,
        false,
    );
    assert_eq!(
        s2_poison.result.stage,
        RenderStage::PlainTextEscapeHatch {
            reason: EscapeHatchReason::NestingTooDeep
        }
    );
    assert!(s2_poison.pixel_buffer.is_empty());

    // 5. Link mismatch, Punycode IDN, and Bidi override attachment detection
    let phish = fixture_bytes("05-phishing-bidi.eml");
    let s1_phish = extract_stage1(5, &phish);
    assert_eq!(s1_phish.summary.attachments.len(), 2);
    assert!(
        s1_phish
            .summary
            .attachments
            .iter()
            .any(|a| a.has_bidi_override && a.scan_state == ScanState::Suspicious)
    );
    let phish_html = s1_phish.html_body.as_deref().expect("phish html");
    let s2_phish = render_stage2_tiles(
        5,
        SandboxStatus::Enforced,
        phish_html,
        640,
        1000,
        PixelFormat::Bgra8,
        false,
    );
    assert!(s2_phish.result.links.iter().any(|l| l.text_host_mismatch));
    assert!(s2_phish.result.links.iter().any(|l| l.is_homograph_punycode));
}

#[test]
fn real_worker_binary_self_check_and_render_stdio_respect_sandbox_contract() {
    let bin = env!("CARGO_BIN_EXE_tmail-content-worker");

    let self_out = Command::new(bin)
        .arg("--self-check")
        .output()
        .expect("run tmail-content-worker --self-check");
    assert!(self_out.status.success());
    let stdout = String::from_utf8_lossy(&self_out.stdout);
    assert!(stdout.contains("tile_height_px=512"), "stdout={stdout}");

    let raw_eml = fixture_bytes("01-standard-cjk.eml");
    let req = RenderRequest {
        request_id: 77,
        account_id: "acct".to_owned(),
        message_id: "msg-01".to_owned(),
        shm_token: "stdio".to_owned(),
        raw_byte_len: raw_eml.len(),
        viewport_width_px: 640,
        scale_factor_milli: 1000,
        pixel_format: PixelFormat::Bgra8,
        allow_remote_content: false,
        resolved_remote_images: std::collections::HashMap::new(),
        dark_mode_adapt: false,
    };

    let mut child = Command::new(bin)
        .arg("--render-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn --render-stdio");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let req_line = serde_json::to_string(&req).expect("serialize req");
        stdin.write_all(req_line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.write_all(&raw_eml).unwrap();
        stdin.flush().unwrap();
    }

    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line1 = String::new();
    reader.read_line(&mut line1).expect("read stage1");
    let env1: WorkerStage1Envelope = serde_json::from_str(&line1).expect("parse stage1");
    assert!(env1.summary.plain_text.contains("简体中文"));
    assert_eq!(env1.summary.remote_resource_count, 1);

    let mut line2 = String::new();
    reader.read_line(&mut line2).expect("read stage2");
    let env2: WorkerStage2Envelope = serde_json::from_str(&line2).expect("parse stage2");
    let mut px_buf = vec![0u8; env2.pixel_bytes_len];
    if !px_buf.is_empty() {
        reader.read_exact(&mut px_buf).expect("read pixels");
    }

    // Fail-Closed contract: if OS sandbox was unavailable, Stage 2 MUST NOT render HTML tiles.
    if env1.sandbox != SandboxStatus::Enforced {
        assert_eq!(
            env2.result.stage,
            RenderStage::PlainTextEscapeHatch {
                reason: EscapeHatchReason::SandboxFailClosed
            }
        );
        assert_eq!(env2.pixel_bytes_len, 0);
    } else {
        assert_eq!(env2.result.stage, RenderStage::SanitizedHtmlTiles);
        assert!(!env2.result.tiles.is_empty());
    }

    let status = child.wait().expect("wait child");
    assert!(status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn real_worker_binary_reads_sealed_ro_memfd_shm_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_tmail-content-worker");
    let raw_eml = fixture_bytes("02-gbk-chinese.eml");
    let shm = mail_platform::linux::LinuxShm::from_bytes_sealed_ro("tmail-int-shm", &raw_eml)
        .expect("create sealed ro memfd");
    let (mut child, shm_token) = mail_platform::linux::spawn_linux_worker_with_shm(
        std::path::Path::new(bin),
        &["--render-stdio", "--shm-input-fd3"],
        &shm,
        &[],
    )
    .expect("spawn worker with sealed memfd");

    let req = RenderRequest {
        request_id: 88,
        account_id: "acct-shm".to_owned(),
        message_id: "msg-02".to_owned(),
        shm_token,
        raw_byte_len: raw_eml.len(),
        viewport_width_px: 640,
        scale_factor_milli: 1000,
        pixel_format: PixelFormat::Bgra8,
        allow_remote_content: false,
        resolved_remote_images: std::collections::HashMap::new(),
        dark_mode_adapt: false,
    };

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let req_line = serde_json::to_string(&req).expect("serialize shm req");
        stdin.write_all(req_line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line1 = String::new();
    reader.read_line(&mut line1).expect("read stage1 shm");
    let env1: WorkerStage1Envelope = serde_json::from_str(&line1).expect("parse stage1 shm");
    assert!(env1.summary.plain_text.contains("中文测试"));
    assert!(!env1.summary.plain_text.contains('\u{FFFD}'));
    assert!(child.wait().expect("wait shm child").success());
}

#[cfg(target_os = "linux")]
#[test]
fn real_worker_binary_blocks_network_socket_under_seccomp() {
    let bin = env!("CARGO_BIN_EXE_tmail-content-worker");
    let out = Command::new(bin)
        .args(["--seccomp-probe", "--seccomp-only-test"])
        .output()
        .expect("run --seccomp-probe --seccomp-only-test");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("seccomp_socket_blocked=true kind=PermissionDenied"),
        "stdout={stdout}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_sandbox_audit_and_close_range_contract() {
    let report = mail_platform::probe_sandbox_audit();
    assert_eq!(report.platform, "linux");
    assert!(report.checks.len() >= 4);
    assert!(report.checks.iter().any(|c| c.name.contains("seccomp") && c.passed));
    assert!(report.checks.iter().any(|c| c.name.contains("memfd") && c.passed));

    if !mail_platform::linux::is_landlock_supported() {
        assert_eq!(report.overall_status, SandboxStatus::UnavailableFailClosed);
    }
}

#[test]
fn real_worker_binary_pdf_preview_stdio_strips_threats_and_respects_sandbox() {
    let bin = env!("CARGO_BIN_EXE_tmail-content-worker");
    let pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /JavaScript (x) >> endobj\n2 0 obj << /Type /Page >>\nstream\nBT /F1 12 Tf (Sandboxed PDF Hello) Tj ET\nendstream\nendobj\n%%EOF\n";
    let req = PdfPreviewRequest {
        request_id: 77,
        account_id: "acct-pdf".to_owned(),
        attachment_id: "att-pdf".to_owned(),
        filename: "test.pdf".to_owned(),
        raw_byte_len: pdf.len(),
        viewport_width_px: 600,
        scale_factor_milli: 1000,
        pixel_format: PixelFormat::Bgra8,
        dark_mode_adapt: false,
    };

    let mut child = Command::new(bin)
        .arg("--pdf-preview-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn pdf preview worker");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let hdr = serde_json::to_vec(&req).unwrap();
        stdin.write_all(&hdr).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.write_all(pdf).unwrap();
        stdin.flush().unwrap();
    }
    drop(child.stdin.take());

    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("read pdf envelope");
    let status = child.wait().expect("wait pdf child");
    if line.trim().is_empty() {
        // On kernels without Landlock/sandbox enforcement, worker MUST fail-closed without parsing PDF bytes.
        assert!(!status.success(), "unsandboxed worker must exit non-zero");
        return;
    }
    let env: WorkerPdfPreviewEnvelope = serde_json::from_str(&line).expect("parse pdf envelope");
    assert_eq!(env.result.request_id, 77);
    assert_eq!(env.sandbox, SandboxStatus::Enforced);
    assert!(env.result.stripped_threats.contains(&"/JavaScript".to_owned()));
    assert!(env.result.extracted_text.contains("Sandboxed PDF Hello"));
    if env.pixel_bytes_len > 0 {
        let mut px = vec![0u8; env.pixel_bytes_len];
        reader.read_exact(&mut px).unwrap();
    }
    assert!(status.success());
}
