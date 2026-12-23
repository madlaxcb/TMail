//! Sandboxed content worker: probes/enforces OS sandbox, parses RFC5322/MIME
//! (Stage 1), and CPU-rasterizes sanitized HTML into 512 px tiles (Stage 2).

#![forbid(unsafe_code)]

use mail_core::ipc::{
    ExtractAttachmentsRequest, PdfPreviewRequest, RenderRequest, Stage2Result,
    WorkerExtractAttachmentsEnvelope, WorkerPdfPreviewEnvelope, WorkerStage1Envelope,
    WorkerStage2Envelope,
};
use mail_core::{EscapeHatchReason, RenderStage, SandboxStatus};
use mail_platform::{
    enforce_worker_sandbox, reclaim_idle_heap, SandboxCapabilities, WorkerSandboxConfig,
};
use mail_renderer::pdf_preview::{MAX_PDF_BYTES, inspect_and_render_pdf_preview};
use mail_renderer::pipeline::{
    extract_attachments_payload, extract_stage1, render_stage2_tiles_with_assets, RenderedTiles,
};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

const MAX_HEADER_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RAW_EML_BYTES: usize = 32 * 1024 * 1024;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--self-check") {
        println!("{}", run_self_check());
        return;
    }
    if args.iter().any(|a| a == "--seccomp-probe") {
        let seccomp_only = args.iter().any(|a| a == "--seccomp-only-test");
        std::process::exit(run_seccomp_probe(seccomp_only));
    }
    if args.iter().any(|a| a == "--render-stdio") {
        let keep_shm_fd3 = args.iter().any(|a| a == "--shm-input-fd3");
        if let Err(err) = run_render_stdio(keep_shm_fd3) {
            eprintln!("tmail-content-worker render error: {err}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--pdf-preview-stdio") {
        if let Err(err) = run_pdf_preview_stdio() {
            eprintln!("tmail-content-worker pdf preview error: {err}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--extract-attachments-stdio") {
        let keep_shm_fd3 = args.iter().any(|a| a == "--shm-input-fd3");
        if let Err(err) = run_extract_attachments_stdio(keep_shm_fd3) {
            eprintln!("tmail-content-worker extract attachments error: {err}");
            std::process::exit(1);
        }
        return;
    }
    eprintln!(
        "tmail-content-worker: pass --self-check, --seccomp-probe, --render-stdio, --pdf-preview-stdio, or --extract-attachments-stdio"
    );
}

fn run_self_check() -> String {
    let caps = SandboxCapabilities::probe();
    let stage = mail_renderer::plan_render_stage(caps.status, 0, 0);
    format!(
        "sandbox={:?} detail={:?} stage={:?} tile_height_px={}",
        caps.status,
        caps.detail,
        stage,
        mail_renderer::PreScanLimits::TILE_HEIGHT_PX
    )
}

fn run_seccomp_probe(seccomp_only_test: bool) -> i32 {
    if seccomp_only_test {
        #[cfg(target_os = "linux")]
        {
            if let Err(err) = mail_platform::linux::install_worker_seccomp(true) {
                eprintln!("seccomp install failed: {err}");
                return 2;
            }
            return probe_blocked_socket();
        }
        #[cfg(not(target_os = "linux"))]
        {
            println!("seccomp_socket_blocked=unsupported_os");
            return 0;
        }
    }

    let caps = enforce_worker_sandbox(&WorkerSandboxConfig::default());
    println!("sandbox={:?} detail={:?}", caps.status, caps.detail);
    if caps.status == SandboxStatus::Enforced {
        return probe_blocked_socket();
    }
    0
}

fn probe_blocked_socket() -> i32 {
    match std::net::TcpListener::bind("127.0.0.1:0") {
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            println!("seccomp_socket_blocked=true kind=PermissionDenied");
            0
        }
        Err(err) => {
            println!("seccomp_socket_blocked=other kind={:?} err={err}", err.kind());
            if cfg!(target_os = "linux") { 3 } else { 0 }
        }
        Ok(_) => {
            eprintln!("SECURITY FAILURE: socket syscall succeeded inside sandbox");
            4
        }
    }
}

fn run_render_stdio(keep_shm_fd3: bool) -> Result<(), String> {
    let cfg = WorkerSandboxConfig {
        min_close_fd: if keep_shm_fd3 { 4 } else { 3 },
        ..WorkerSandboxConfig::default()
    };
    // Lock down the OS sandbox unconditionally before reading any untrusted bytes.
    let caps = enforce_worker_sandbox(&cfg);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    process_render_stream(&caps, &mut reader, &mut writer)
}

fn run_pdf_preview_stdio() -> Result<(), String> {
    let caps = enforce_worker_sandbox(&WorkerSandboxConfig::default());
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    process_pdf_preview_stream(&caps, &mut reader, &mut writer)
}

/// Processes newline-delimited `PdfPreviewRequest` frames + bounded raw PDF bytes.
pub fn process_pdf_preview_stream<R: BufRead, W: Write>(
    caps: &SandboxCapabilities,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String> {
    while let Some(line) = read_bounded_line(reader)? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: PdfPreviewRequest = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid PdfPreviewRequest JSON: {e}"))?;
        if caps.status != SandboxStatus::Enforced {
            return Err(format!(
                "Fail-closed: refusing to parse PDF without enforced OS sandbox ({:?}: {})",
                caps.status, caps.detail
            ));
        }
        if req.raw_byte_len > MAX_PDF_BYTES {
            return Err(format!(
                "pdf raw_byte_len {} exceeds {} byte cap",
                req.raw_byte_len, MAX_PDF_BYTES
            ));
        }
        let mut raw_pdf = vec![0u8; req.raw_byte_len];
        reader
            .read_exact(&mut raw_pdf)
            .map_err(|e| format!("short read on raw pdf payload: {e}"))?;

        let rendered = inspect_and_render_pdf_preview(&req, caps.status, &raw_pdf);
        drop(raw_pdf);

        let env = WorkerPdfPreviewEnvelope {
            sandbox: caps.status,
            sandbox_detail: caps.detail.clone(),
            result: rendered.result,
            pixel_bytes_len: rendered.pixel_buffer.len(),
        };
        serde_json::to_writer(&mut *writer, &env)
            .map_err(|e| format!("write PdfPreview envelope failed: {e}"))?;
        writer
            .write_all(b"\n")
            .and_then(|()| writer.write_all(&rendered.pixel_buffer))
            .and_then(|()| writer.flush())
            .map_err(|e| format!("flush PdfPreview tiles failed: {e}"))?;

        let _ = reclaim_idle_heap();
    }
    Ok(())
}

fn run_extract_attachments_stdio(keep_shm_fd3: bool) -> Result<(), String> {
    let cfg = WorkerSandboxConfig {
        min_close_fd: if keep_shm_fd3 { 4 } else { 3 },
        ..WorkerSandboxConfig::default()
    };
    let caps = enforce_worker_sandbox(&cfg);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    process_extract_attachments_stream(&caps, &mut reader, &mut writer)
}

/// Processes newline-delimited `ExtractAttachmentsRequest` frames inside the OS sandbox.
pub fn process_extract_attachments_stream<R: BufRead, W: Write>(
    caps: &SandboxCapabilities,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String> {
    while let Some(line) = read_bounded_line(reader)? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: ExtractAttachmentsRequest = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid ExtractAttachmentsRequest JSON: {e}"))?;
        if caps.status != SandboxStatus::Enforced {
            return Err(format!(
                "Fail-closed: refusing to extract attachments without enforced OS sandbox ({:?}: {})",
                caps.status, caps.detail
            ));
        }
        if req.raw_byte_len > MAX_RAW_EML_BYTES {
            return Err(format!(
                "raw_byte_len {} exceeds {} byte cap",
                req.raw_byte_len, MAX_RAW_EML_BYTES
            ));
        }

        let raw_eml =
            if req.shm_token.starts_with("shm-fd:") || req.shm_token.starts_with("shm-handle:") {
                mail_platform::read_inherited_shm_ro(&req.shm_token, req.raw_byte_len)?
            } else {
                let mut buf = vec![0u8; req.raw_byte_len];
                reader
                    .read_exact(&mut buf)
                    .map_err(|e| format!("short read on raw email payload: {e}"))?;
                buf
            };

        let (items, payload) = extract_attachments_payload(&raw_eml, &req.target_part_ids);
        drop(raw_eml);

        let env = WorkerExtractAttachmentsEnvelope {
            sandbox: caps.status,
            sandbox_detail: caps.detail.clone(),
            items,
            payload_bytes_len: payload.len(),
        };
        serde_json::to_writer(&mut *writer, &env)
            .map_err(|e| format!("write ExtractAttachments envelope failed: {e}"))?;
        writer
            .write_all(b"\n")
            .and_then(|()| writer.write_all(&payload))
            .and_then(|()| writer.flush())
            .map_err(|e| format!("flush ExtractAttachments payload failed: {e}"))?;

        let _ = reclaim_idle_heap();
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_HEADER_LINE_BYTES + 1) as u64);
    let read = limited
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("read request header failed: {e}"))?;
    if read == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_HEADER_LINE_BYTES {
        return Err("request header exceeded 16 MiB cap".to_owned());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("request header is not valid UTF-8: {e}"))
}

fn build_stage2_output(
    caps: &SandboxCapabilities,
    req: &RenderRequest,
    html_body: Option<&str>,
    inline_cid_images: &HashMap<String, Vec<u8>>,
) -> RenderedTiles {
    if caps.status != SandboxStatus::Enforced {
        return RenderedTiles {
            result: Stage2Result {
                request_id: req.request_id,
                stage: RenderStage::PlainTextEscapeHatch {
                    reason: EscapeHatchReason::SandboxFailClosed,
                },
                document_height_px: 0,
                pixel_format: req.pixel_format,
                tiles: Vec::new(),
                links: Vec::new(),
                text_boxes: Vec::new(),
            },
            pixel_buffer: Vec::new(),
        };
    }

    match html_body {
        Some(html) => render_stage2_tiles_with_assets(
            req.request_id,
            caps.status,
            html,
            req.viewport_width_px,
            req.scale_factor_milli,
            req.pixel_format,
            req.allow_remote_content,
            &req.resolved_remote_images,
            req.dark_mode_adapt,
            inline_cid_images,
        ),
        None => RenderedTiles {
            result: Stage2Result {
                request_id: req.request_id,
                stage: RenderStage::SanitizedHtmlTiles,
                document_height_px: 0,
                pixel_format: req.pixel_format,
                tiles: Vec::new(),
                links: Vec::new(),
                text_boxes: Vec::new(),
            },
            pixel_buffer: Vec::new(),
        },
    }
}

/// Processes newline-delimited `RenderRequest` frames + raw RFC5322 payloads.
pub fn process_render_stream<R: BufRead, W: Write>(
    caps: &SandboxCapabilities,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String> {
    while let Some(line) = read_bounded_line(reader)? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: RenderRequest = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid RenderRequest JSON: {e}"))?;
        if req.raw_byte_len > MAX_RAW_EML_BYTES {
            return Err(format!(
                "raw_byte_len {} exceeds {} byte cap",
                req.raw_byte_len, MAX_RAW_EML_BYTES
            ));
        }

        let raw_eml = if req.shm_token.starts_with("shm-fd:") || req.shm_token.starts_with("shm-handle:") {
            mail_platform::read_inherited_shm_ro(&req.shm_token, req.raw_byte_len)?
        } else {
            let mut buf = vec![0u8; req.raw_byte_len];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("short read on raw email payload: {e}"))?;
            buf
        };

        let extracted = extract_stage1(req.request_id, &raw_eml);
        drop(raw_eml);

        let stage1_env = WorkerStage1Envelope {
            sandbox: caps.status,
            sandbox_detail: caps.detail.clone(),
            summary: extracted.summary,
        };
        serde_json::to_writer(&mut *writer, &stage1_env)
            .map_err(|e| format!("write Stage1 envelope failed: {e}"))?;
        writer
            .write_all(b"\n")
            .and_then(|()| writer.flush())
            .map_err(|e| format!("flush Stage1 envelope failed: {e}"))?;

        let stage2 = build_stage2_output(
            caps,
            &req,
            extracted.html_body.as_deref(),
            &extracted.inline_cid_images,
        );
        let stage2_env = WorkerStage2Envelope {
            result: stage2.result,
            pixel_bytes_len: stage2.pixel_buffer.len(),
        };
        serde_json::to_writer(&mut *writer, &stage2_env)
            .map_err(|e| format!("write Stage2 envelope failed: {e}"))?;
        writer
            .write_all(b"\n")
            .and_then(|()| writer.write_all(&stage2.pixel_buffer))
            .and_then(|()| writer.flush())
            .map_err(|e| format!("flush Stage2 tiles failed: {e}"))?;

        let _ = reclaim_idle_heap();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::PixelFormat;
    use std::io::Cursor;

    fn sample_request(raw_byte_len: usize) -> RenderRequest {
        RenderRequest {
            request_id: 101,
            account_id: "acct-1".to_owned(),
            message_id: "msg-1".to_owned(),
            shm_token: "stdio".to_owned(),
            raw_byte_len,
            viewport_width_px: 600,
            scale_factor_milli: 1000,
            pixel_format: PixelFormat::Bgra8,
            allow_remote_content: false,
            resolved_remote_images: std::collections::HashMap::new(),
            dark_mode_adapt: false,
        }
    }

    fn encode_job(req: &RenderRequest, raw_eml: &[u8]) -> Vec<u8> {
        let mut buf = serde_json::to_vec(req).expect("serialize req");
        buf.push(b'\n');
        buf.extend_from_slice(raw_eml);
        buf
    }

    #[test]
    fn self_check_reports_sandbox_plan_and_tile_height() {
        let report = super::run_self_check();
        assert!(report.contains("sandbox="));
        assert!(report.contains("detail="));
        assert!(report.contains("stage="));
        assert!(report.contains("tile_height_px=512"));
    }

    #[test]
    fn render_stream_enforces_fail_closed_when_sandbox_unavailable() {
        let raw_eml = b"From: Alice <alice@example.com>\r\nSubject: Hi\r\nContent-Type: text/html\r\n\r\n<html><body><p>Plain fallback text</p></body></html>";
        let input = encode_job(&sample_request(raw_eml.len()), raw_eml);
        let caps = SandboxCapabilities {
            status: SandboxStatus::UnavailableFailClosed,
            detail: "test fail-closed".to_owned(),
        };

        let mut out = Vec::new();
        process_render_stream(&caps, &mut Cursor::new(input), &mut out).expect("process");

        let mut out_cur = BufReader::new(Cursor::new(out));
        let mut line1 = String::new();
        out_cur.read_line(&mut line1).expect("read stage1");
        let env1: WorkerStage1Envelope = serde_json::from_str(&line1).expect("parse stage1");
        assert_eq!(env1.sandbox, SandboxStatus::UnavailableFailClosed);
        assert!(env1.summary.plain_text.contains("Plain fallback text"));

        let mut line2 = String::new();
        out_cur.read_line(&mut line2).expect("read stage2");
        let env2: WorkerStage2Envelope = serde_json::from_str(&line2).expect("parse stage2");
        assert_eq!(
            env2.result.stage,
            RenderStage::PlainTextEscapeHatch {
                reason: EscapeHatchReason::SandboxFailClosed
            }
        );
        assert_eq!(env2.pixel_bytes_len, 0);
    }

    #[test]
    fn render_stream_outputs_stage1_and_stage2_tiles_when_enforced() {
        let raw_eml = b"From: Alice <alice@example.com>\r\nSubject: HTML Mail\r\nContent-Type: text/html\r\n\r\n<html><body><h1>Tile Test</h1><p><a href=\"https://example.com\">Open</a></p></body></html>";
        let input = encode_job(&sample_request(raw_eml.len()), raw_eml);
        let caps = SandboxCapabilities {
            status: SandboxStatus::Enforced,
            detail: "test enforced".to_owned(),
        };

        let mut out = Vec::new();
        process_render_stream(&caps, &mut Cursor::new(input), &mut out).expect("process");

        let mut out_cur = BufReader::new(Cursor::new(out));
        let mut line1 = String::new();
        out_cur.read_line(&mut line1).expect("read stage1");
        let env1: WorkerStage1Envelope = serde_json::from_str(&line1).expect("parse stage1");
        assert_eq!(env1.sandbox, SandboxStatus::Enforced);
        assert_eq!(env1.summary.subject, "HTML Mail");

        let mut line2 = String::new();
        out_cur.read_line(&mut line2).expect("read stage2");
        let env2: WorkerStage2Envelope = serde_json::from_str(&line2).expect("parse stage2");
        assert_eq!(env2.result.stage, RenderStage::SanitizedHtmlTiles);
        assert!(!env2.result.tiles.is_empty());
        assert!(env2.pixel_bytes_len > 0);

        let mut pixels = vec![0u8; env2.pixel_bytes_len];
        out_cur.read_exact(&mut pixels).expect("read tile pixels");
        assert_eq!(pixels.len(), env2.pixel_bytes_len);
    }

    #[test]
    fn render_stream_rejects_oversized_raw_eml_request() {
        let input = encode_job(&sample_request(MAX_RAW_EML_BYTES + 1), &[]);
        let caps = SandboxCapabilities {
            status: SandboxStatus::UnavailableFailClosed,
            detail: "test".to_owned(),
        };
        let mut out = Vec::new();
        let err = process_render_stream(&caps, &mut Cursor::new(input), &mut out)
            .expect_err("oversized payload must fail");
        assert!(err.contains("exceeds"));
    }
}
