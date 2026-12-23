//! UI-framework-agnostic host supervisor managing `tmail-content-worker` child execution,
//! OS sandbox handoff, per-message 2-failure circuit breaking, and raw pixel tile framing
//! (`BGRA8` for GPUI, `RGBA8`/`RGB8` for pure-CPU Iced software rendering).

use mail_core::ipc::{
    CircuitBreakerState, ExtractAttachmentsRequest, ExtractedAttachmentItem, LinkHitTarget,
    PdfPreviewRequest, PdfPreviewResult, RenderRequest, Stage1Summary, Stage2Result, TileMeta,
    WorkerExtractAttachmentsEnvelope, WorkerPdfPreviewEnvelope, WorkerStage1Envelope,
    WorkerStage2Envelope,
};
use mail_core::{EscapeHatchReason, PixelFormat, RenderStage, SandboxStatus};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(not(target_os = "windows"))]
use std::time::Instant;

const MAX_STAGE_PIXELS_BYTES: usize = 128 * 1024 * 1024;
const MAX_EXTRACTED_ATTACHMENTS_FRAME_BYTES: usize = 40 * 1024 * 1024;
const WORKER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Decoded attachment bytes extracted by the sandboxed content worker.
#[derive(Debug, Clone)]
pub struct ExtractedAttachmentBlob {
    pub part_id: String,
    pub filename: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub truncated_or_skipped: bool,
}

/// One rasterized 512 px tile in the requested `PixelFormat`.
#[derive(Clone)]
pub struct RawTile {
    pub meta: TileMeta,
    pub pixel_format: PixelFormat,
    pub bytes: Vec<u8>,
}

/// Framework-agnostic result from dispatching one email through `tmail-content-worker`.
#[derive(Clone)]
pub struct RawWorkerRenderResult {
    pub sandbox: SandboxStatus,
    pub sandbox_detail: String,
    pub stage1: Stage1Summary,
    pub stage2: Stage2Result,
    pub tiles: Vec<RawTile>,
    pub worker_error: Option<String>,
    pub circuit_tripped: bool,
}

/// Input descriptor passed to `WorkerSupervisor::render_message_with_format`.
pub struct RenderJobInput<'a> {
    pub account_id: &'a str,
    pub message_id: &'a str,
    pub subject_hint: &'a str,
    pub sender_hint: &'a str,
    pub plain_fallback: &'a str,
    pub raw_eml: &'a [u8],
    pub viewport_width_px: u32,
    pub scale_factor_milli: u32,
    pub allow_remote_content: bool,
    pub resolved_remote_images: &'a HashMap<String, String>,
    pub dark_mode_adapt: bool,
}

/// Input descriptor passed to `WorkerSupervisor::preview_pdf_attachment_with_format`.
pub struct PdfPreviewJobInput<'a> {
    pub account_id: &'a str,
    pub attachment_id: &'a str,
    pub filename: &'a str,
    pub raw_pdf: &'a [u8],
    pub viewport_width_px: u32,
    pub scale_factor_milli: u32,
    pub dark_mode_adapt: bool,
}

/// Framework-agnostic result of sandboxed PDF preview.
#[derive(Clone)]
pub struct RawWorkerPdfPreviewResult {
    pub sandbox: SandboxStatus,
    pub sandbox_detail: String,
    pub result: PdfPreviewResult,
    pub tiles: Vec<RawTile>,
}

/// Host supervisor owning per-account worker isolation and per-message `CircuitBreakerState`.
pub struct WorkerSupervisor {
    worker_bin: PathBuf,
    breaker: CircuitBreakerState,
    next_request_id: u64,
    active_account_id: Option<String>,
    account_isolation_rebuilds: u64,
}

impl WorkerSupervisor {
    /// Discovers the sibling `tmail-content-worker` executable next to the running binary
    /// (or honors `TMAIL_WORKER_BIN` when explicitly provided for tests).
    pub fn discover() -> Self {
        let bin = std::env::var_os("TMAIL_WORKER_BIN")
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .unwrap_or_else(default_worker_binary_path);
        Self {
            worker_bin: bin,
            breaker: CircuitBreakerState::new(),
            next_request_id: 1,
            active_account_id: None,
            account_isolation_rebuilds: 0,
        }
    }

    pub fn with_worker_bin(worker_bin: PathBuf) -> Self {
        Self {
            worker_bin,
            breaker: CircuitBreakerState::new(),
            next_request_id: 1,
            active_account_id: None,
            account_isolation_rebuilds: 0,
        }
    }

    pub fn account_isolation_rebuilds(&self) -> u64 {
        self.account_isolation_rebuilds
    }

    /// Enforces per-account worker boundary: switching accounts forces a fresh isolated child.
    pub fn ensure_account_isolation(&mut self, account_id: &str) {
        if self.active_account_id.as_deref() != Some(account_id) {
            if self.active_account_id.is_some() {
                self.account_isolation_rebuilds = self.account_isolation_rebuilds.saturating_add(1);
            }
            self.active_account_id = Some(account_id.to_owned());
        }
    }

    pub fn is_tripped(&self, message_id: &str) -> bool {
        self.breaker.is_tripped(message_id)
    }

    pub fn reset_breaker(&mut self, message_id: &str) {
        self.breaker.reset(message_id);
    }

    /// Dispatches `job.raw_eml` through an isolated per-account `tmail-content-worker` child.
    /// Records crashes/timeouts against `CircuitBreakerState` and falls back to plain text at 2 failures.
    pub fn render_message_with_format(
        &mut self,
        job: &RenderJobInput<'_>,
        pixel_format: PixelFormat,
    ) -> RawWorkerRenderResult {
        self.ensure_account_isolation(job.account_id);
        self.next_request_id += 1;
        let request_id = self.next_request_id;

        if self.breaker.is_tripped(job.message_id) {
            return fallback_result(
                request_id,
                SandboxStatus::UnavailableFailClosed,
                "circuit breaker tripped after 2 worker failures".to_owned(),
                job,
                pixel_format,
                Some("Worker crashed/timed out twice for this message; locked to safe plain text.".to_owned()),
                true,
            );
        }

        let req = RenderRequest {
            request_id,
            account_id: job.account_id.to_owned(),
            message_id: job.message_id.to_owned(),
            shm_token: "stdio".to_owned(),
            raw_byte_len: job.raw_eml.len(),
            viewport_width_px: job.viewport_width_px,
            scale_factor_milli: job.scale_factor_milli,
            pixel_format,
            allow_remote_content: job.allow_remote_content,
            resolved_remote_images: job.resolved_remote_images.clone(),
            dark_mode_adapt: job.dark_mode_adapt,
        };

        match self.invoke_worker_stdio(&req, job.raw_eml) {
            Ok(ok) => ok,
            Err(err) => {
                let tripped = self.breaker.record_failure(job.message_id);
                fallback_result(
                    request_id,
                    SandboxStatus::UnavailableFailClosed,
                    format!("worker execution failure ({err})"),
                    job,
                    pixel_format,
                    Some(err),
                    tripped,
                )
            }
        }
    }

    fn invoke_worker_stdio(
        &self,
        req: &RenderRequest,
        raw_eml: &[u8],
    ) -> Result<RawWorkerRenderResult, String> {
        if !self.worker_bin.exists() {
            return Err(format!(
                "content worker binary not found at {}",
                self.worker_bin.display()
            ));
        }

        #[cfg(target_os = "windows")]
        {
            self.invoke_windows_appcontainer(req, raw_eml)
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.invoke_unix_stdio(req, raw_eml)
        }
    }

    /// Dispatches untrusted PDF bytes through an isolated `tmail-content-worker --pdf-preview-stdio` child.
    pub fn preview_pdf_attachment_with_format(
        &mut self,
        job: &PdfPreviewJobInput<'_>,
        pixel_format: PixelFormat,
    ) -> Result<RawWorkerPdfPreviewResult, String> {
        self.ensure_account_isolation(job.account_id);
        self.next_request_id += 1;
        let request_id = self.next_request_id;
        if !self.worker_bin.exists() {
            return Err(format!(
                "content worker binary not found at {}",
                self.worker_bin.display()
            ));
        }

        let req = PdfPreviewRequest {
            request_id,
            account_id: job.account_id.to_owned(),
            attachment_id: job.attachment_id.to_owned(),
            filename: job.filename.to_owned(),
            raw_byte_len: job.raw_pdf.len(),
            viewport_width_px: job.viewport_width_px,
            scale_factor_milli: job.scale_factor_milli,
            pixel_format,
            dark_mode_adapt: job.dark_mode_adapt,
        };

        #[cfg(target_os = "windows")]
        {
            let exe = self
                .worker_bin
                .to_str()
                .ok_or_else(|| "worker binary path is not UTF-8".to_owned())?;
            let mut proc = mail_platform::windows::spawn_appcontainer_stdio_worker(
                "tmail.content.worker.v1",
                exe,
                "--pdf-preview-stdio",
                512 * 1024 * 1024,
            )?;
            if let Some(mut stdin) = proc.stdin.take() {
                let header =
                    serde_json::to_string(&req).map_err(|e| format!("encode pdf req: {e}"))?;
                stdin
                    .write_all(header.as_bytes())
                    .and_then(|()| stdin.write_all(b"\n"))
                    .and_then(|()| stdin.write_all(job.raw_pdf))
                    .and_then(|()| stdin.flush())
                    .map_err(|e| format!("write pdf payload failed: {e}"))?;
            }
            let stdout = proc
                .stdout
                .try_clone()
                .map_err(|e| format!("clone pdf stdout handle: {e}"))?;
            let res = read_pdf_preview_frame(stdout);
            let _ = proc.wait_timeout(WORKER_READ_TIMEOUT);
            res
        }
        #[cfg(not(target_os = "windows"))]
        {
            use std::process::{Command, Stdio};
            let mut cmd = Command::new(&self.worker_bin);
            cmd.arg("--pdf-preview-stdio")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Ok(path) = std::env::var("PATH") {
                cmd.env("PATH", path);
            }
            if let Ok(fc) = std::env::var("FONTCONFIG_FILE") {
                cmd.env("FONTCONFIG_FILE", fc);
            }
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn pdf worker failed: {e}"))?;
            let mut stdin = child.stdin.take().ok_or("pdf worker stdin unavailable")?;
            let stdout = child.stdout.take().ok_or("pdf worker stdout unavailable")?;

            let header = serde_json::to_string(&req).map_err(|e| format!("encode pdf req: {e}"))?;
            stdin
                .write_all(header.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.write_all(job.raw_pdf))
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("write pdf payload failed: {e}"))?;
            drop(stdin);

            let res = read_pdf_preview_frame(stdout);
            let _ = child.wait();
            res
        }
    }

    #[cfg(not(target_os = "windows"))]
    fn invoke_unix_stdio(
        &self,
        req: &RenderRequest,
        raw_eml: &[u8],
    ) -> Result<RawWorkerRenderResult, String> {
        #[cfg(target_os = "linux")]
        {
            let shm = mail_platform::linux::LinuxShm::from_bytes_sealed_ro("tmail-eml", raw_eml)?;
            let path_val = std::env::var("PATH").unwrap_or_default();
            let fc_val = std::env::var("FONTCONFIG_FILE").ok();
            let mut env_refs = vec![("PATH", path_val.as_str())];
            if let Some(ref fc) = fc_val {
                env_refs.push(("FONTCONFIG_FILE", fc.as_str()));
            }
            let (mut child, shm_token) = mail_platform::linux::spawn_linux_worker_with_shm(
                &self.worker_bin,
                &["--render-stdio", "--shm-input-fd3"],
                &shm,
                &env_refs,
            )?;
            let mut shm_req = req.clone();
            shm_req.shm_token = shm_token;

            let mut stdin = child.stdin.take().ok_or("worker stdin unavailable")?;
            let stdout = child.stdout.take().ok_or("worker stdout unavailable")?;
            let header = serde_json::to_string(&shm_req).map_err(|e| format!("encode request: {e}"))?;
            stdin
                .write_all(header.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("write SHM request header failed: {e}"))?;
            drop(stdin);

            let result = read_worker_frames_with_timeout(stdout, WORKER_READ_TIMEOUT);
            drop(shm);
            if result.is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return result;
            }

            let started = Instant::now();
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() && result.is_err() {
                            return Err(format!("worker exited with status {status}"));
                        }
                        break;
                    }
                    Ok(None) => {
                        if started.elapsed() >= WORKER_READ_TIMEOUT {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err("worker exceeded execution timeout".to_owned());
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(format!("wait worker failed: {e}")),
                }
            }
            result
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::process::{Command, Stdio};

            let mut cmd = Command::new(&self.worker_bin);
            cmd.arg("--render-stdio")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Ok(path) = std::env::var("PATH") {
                cmd.env("PATH", path);
            }
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn worker failed: {e}"))?;
            let mut stdin = child.stdin.take().ok_or("worker stdin unavailable")?;
            let stdout = child.stdout.take().ok_or("worker stdout unavailable")?;

            let header = serde_json::to_string(req).map_err(|e| format!("encode request: {e}"))?;
            stdin
                .write_all(header.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.write_all(raw_eml))
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("write request payload failed: {e}"))?;
            drop(stdin);

            let result = read_worker_frames_with_timeout(stdout, WORKER_READ_TIMEOUT);
            if result.is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return result;
            }
            let started = Instant::now();
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() && result.is_err() {
                            return Err(format!("worker exited with status {status}"));
                        }
                        break;
                    }
                    Ok(None) => {
                        if started.elapsed() >= WORKER_READ_TIMEOUT {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err("worker exceeded execution timeout".to_owned());
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(format!("wait worker failed: {e}")),
                }
            }
            result
        }
    }

    #[cfg(target_os = "windows")]
    fn invoke_windows_appcontainer(
        &self,
        req: &RenderRequest,
        raw_eml: &[u8],
    ) -> Result<RawWorkerRenderResult, String> {
        let exe = self
            .worker_bin
            .to_str()
            .ok_or_else(|| "worker binary path is not UTF-8".to_owned())?;
        let shm = mail_platform::windows::WindowsShm::from_bytes("tmail-eml", raw_eml)?;
        let (mut proc, shm_token) = mail_platform::windows::spawn_appcontainer_stdio_worker_with_shm(
            "tmail.content.worker.v1",
            exe,
            "--render-stdio",
            &shm,
            512 * 1024 * 1024,
        )?;
        let mut shm_req = req.clone();
        shm_req.shm_token = shm_token;

        if let Some(mut stdin) = proc.stdin.take() {
            let header =
                serde_json::to_string(&shm_req).map_err(|e| format!("encode request: {e}"))?;
            stdin
                .write_all(header.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("write SHM request header failed: {e}"))?;
        }

        let stdout = proc
            .stdout
            .try_clone()
            .map_err(|e| format!("clone stdout handle: {e}"))?;
        let parsed = read_worker_frames_with_timeout(stdout, WORKER_READ_TIMEOUT);
        drop(shm);
        let code = proc.wait_timeout(WORKER_READ_TIMEOUT)?;
        if let Err(err) = parsed {
            let mut stderr_buf = Vec::new();
            let _ = (&mut proc.stderr).take(4096).read_to_end(&mut stderr_buf);
            let stderr_msg = String::from_utf8_lossy(&stderr_buf).trim().to_owned();
            if !stderr_msg.is_empty() {
                return Err(format!("{err} (exit={code}, stderr={stderr_msg})"));
            }
            if code != 0 {
                return Err(format!("AppContainer worker exited with code {code}: {err}"));
            }
            return Err(err);
        }
        parsed
    }
}

/// Extracts raw attachment bytes from an encrypted-at-rest `raw_eml` buffer
/// inside the OS-sandboxed `tmail-content-worker --extract-attachments-stdio` process.
pub fn extract_attachments_sandboxed(
    raw_eml: &[u8],
    target_part_ids: &[String],
) -> Result<Vec<ExtractedAttachmentBlob>, String> {
    let worker_bin = default_worker_binary_path();
    if !worker_bin.exists() {
        return Err(format!(
            "content worker binary not found at {}",
            worker_bin.display()
        ));
    }
    let req = ExtractAttachmentsRequest {
        request_id: 1,
        shm_token: "stdio".to_owned(),
        raw_byte_len: raw_eml.len(),
        target_part_ids: target_part_ids.to_vec(),
    };

    #[cfg(target_os = "windows")]
    {
        let exe = worker_bin
            .to_str()
            .ok_or_else(|| "worker binary path is not UTF-8".to_owned())?;
        let shm = mail_platform::windows::WindowsShm::from_bytes("tmail-att", raw_eml)?;
        let (mut proc, shm_token) = mail_platform::windows::spawn_appcontainer_stdio_worker_with_shm(
            "tmail.content.worker.v1",
            exe,
            "--extract-attachments-stdio",
            &shm,
            512 * 1024 * 1024,
        )?;
        let mut shm_req = req;
        shm_req.shm_token = shm_token;
        if let Some(mut stdin) = proc.stdin.take() {
            let header =
                serde_json::to_string(&shm_req).map_err(|e| format!("encode request: {e}"))?;
            stdin
                .write_all(header.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("write extract request header failed: {e}"))?;
        }
        let stdout = proc
            .stdout
            .try_clone()
            .map_err(|e| format!("clone stdout handle: {e}"))?;
        let parsed = read_extract_attachments_with_timeout(stdout, WORKER_READ_TIMEOUT);
        drop(shm);
        let code = proc.wait_timeout(WORKER_READ_TIMEOUT)?;
        if let Err(err) = parsed {
            let mut stderr_buf = Vec::new();
            let _ = (&mut proc.stderr).take(4096).read_to_end(&mut stderr_buf);
            let stderr_msg = String::from_utf8_lossy(&stderr_buf).trim().to_owned();
            if !stderr_msg.is_empty() {
                return Err(format!("{err} (exit={code}, stderr={stderr_msg})"));
            }
            return Err(err);
        }
        parsed
    }
    #[cfg(not(target_os = "windows"))]
    {
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(&worker_bin);
        cmd.arg("--extract-attachments-stdio")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn extract worker failed: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let header =
                serde_json::to_string(&req).map_err(|e| format!("encode request: {e}"))?;
            stdin
                .write_all(header.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.write_all(raw_eml))
                .and_then(|()| stdin.flush())
                .map_err(|e| format!("write extract payload failed: {e}"))?;
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "extract worker stdout missing".to_owned())?;
        let parsed = read_extract_attachments_with_timeout(stdout, WORKER_READ_TIMEOUT);
        if parsed.is_err() {
            let _ = child.kill();
        }
        let status = child
            .wait()
            .map_err(|e| format!("wait extract worker failed: {e}"))?;
        if let Err(err) = parsed {
            let mut stderr_buf = Vec::new();
            if let Some(stderr) = child.stderr.take() {
                let _ = stderr.take(4096).read_to_end(&mut stderr_buf);
            }
            let stderr_msg = String::from_utf8_lossy(&stderr_buf).trim().to_owned();
            if !stderr_msg.is_empty() {
                return Err(format!("{err} (exit={status}, stderr={stderr_msg})"));
            }
            return Err(err);
        }
        parsed
    }
}

fn read_extract_attachments_with_timeout<R: Read + Send + 'static>(
    stdout: R,
    timeout: Duration,
) -> Result<Vec<ExtractedAttachmentBlob>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_extract_attachments_frame(stdout));
    });
    rx.recv_timeout(timeout)
        .map_err(|_| "extract worker exceeded execution timeout".to_owned())?
}

fn read_extract_attachments_frame<R: Read>(
    stdout: R,
) -> Result<Vec<ExtractedAttachmentBlob>, String> {
    let mut reader = BufReader::new(stdout);
    let line = read_bounded_host_line(&mut reader, 4 * 1024 * 1024)?;
    if line.is_empty() {
        return Err("worker closed pipe before extract attachments response".to_owned());
    }
    let env: WorkerExtractAttachmentsEnvelope =
        serde_json::from_str(&line).map_err(|e| format!("parse extract envelope: {e}"))?;
    if env.sandbox != SandboxStatus::Enforced {
        return Err(format!(
            "Fail-closed: attachment extraction refused because sandbox is {:?} ({})",
            env.sandbox, env.sandbox_detail
        ));
    }
    if env.payload_bytes_len > MAX_EXTRACTED_ATTACHMENTS_FRAME_BYTES {
        return Err(format!(
            "extracted attachments payload exceeded {} bytes",
            MAX_EXTRACTED_ATTACHMENTS_FRAME_BYTES
        ));
    }
    let mut raw_payload = vec![0u8; env.payload_bytes_len];
    if !raw_payload.is_empty() {
        reader
            .read_exact(&mut raw_payload)
            .map_err(|e| format!("truncated extracted attachments payload: {e}"))?;
    }
    let mut out = Vec::with_capacity(env.items.len());
    for ExtractedAttachmentItem {
        part_id,
        filename,
        mime_type,
        byte_offset,
        byte_len,
        truncated_or_skipped,
    } in env.items
    {
        if truncated_or_skipped {
            out.push(ExtractedAttachmentBlob {
                part_id,
                filename,
                mime_type,
                bytes: Vec::new(),
                truncated_or_skipped: true,
            });
            continue;
        }
        let end = byte_offset
            .checked_add(byte_len)
            .ok_or_else(|| "extracted attachment slice overflow".to_owned())?;
        if end > raw_payload.len() {
            return Err("extracted attachment slice out of bounds".to_owned());
        }
        out.push(ExtractedAttachmentBlob {
            part_id,
            filename,
            mime_type,
            bytes: raw_payload[byte_offset..end].to_vec(),
            truncated_or_skipped: false,
        });
    }
    Ok(out)
}

fn default_worker_binary_path() -> PathBuf {
    let name = if cfg!(target_os = "windows") {
        "tmail-content-worker.exe"
    } else {
        "tmail-content-worker"
    };
    let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    else {
        return PathBuf::from(name);
    };
    let exact = dir.join(name);
    if exact.exists() {
        return exact;
    }
    // Fallback for standalone versioned binaries in `dist/vX.Y.Z/`
    // (e.g. `tmail-desktop-v2.3.1-amd64.exe` next to `tmail-content-worker-v2.3.1-amd64.exe`).
    if let Ok(entries) = std::fs::read_dir(&dir) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    return false;
                };
                if cfg!(target_os = "windows") {
                    fname.starts_with("tmail-content-worker") && fname.ends_with(".exe")
                } else {
                    fname.starts_with("tmail-content-worker-") && !fname.ends_with(".minisig")
                }
            })
            .collect();
        candidates.sort();
        if let Some(found) = candidates.pop() {
            return found;
        }
    }
    exact
}

fn read_worker_frames_with_timeout<R: Read + Send + 'static>(
    stdout: R,
    timeout: Duration,
) -> Result<RawWorkerRenderResult, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_worker_frames(stdout));
    });
    rx.recv_timeout(timeout)
        .map_err(|_| "worker exceeded execution timeout".to_owned())?
}

fn read_bounded_host_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("read worker frame line failed: {e}"))?;
    if n > max_bytes {
        return Err(format!("worker frame header exceeded {max_bytes} byte limit"));
    }
    String::from_utf8(buf).map_err(|e| format!("worker frame header not UTF-8: {e}"))
}

pub fn read_worker_frames<R: Read>(stdout: R) -> Result<RawWorkerRenderResult, String> {
    let mut reader = BufReader::new(stdout);
    let line1 = read_bounded_host_line(&mut reader, 4 * 1024 * 1024)?;
    if line1.is_empty() {
        return Err("worker closed pipe before Stage1 response".to_owned());
    }
    let stage1_env: WorkerStage1Envelope =
        serde_json::from_str(&line1).map_err(|e| format!("parse Stage1 envelope: {e}"))?;

    let line2 = read_bounded_host_line(&mut reader, 4 * 1024 * 1024)?;
    if line2.is_empty() {
        return Err("worker closed pipe before Stage2 response".to_owned());
    }
    let stage2_env: WorkerStage2Envelope =
        serde_json::from_str(&line2).map_err(|e| format!("parse Stage2 envelope: {e}"))?;
    if stage2_env.pixel_bytes_len > MAX_STAGE_PIXELS_BYTES {
        return Err(format!(
            "worker returned oversized pixel payload ({} bytes)",
            stage2_env.pixel_bytes_len
        ));
    }

    let mut raw_pixels = vec![0u8; stage2_env.pixel_bytes_len];
    if !raw_pixels.is_empty() {
        reader
            .read_exact(&mut raw_pixels)
            .map_err(|e| format!("truncated pixel tile buffer: {e}"))?;
    }

    let tiles = decode_raw_tiles(
        &stage2_env.result.tiles,
        stage2_env.result.pixel_format,
        &raw_pixels,
    )?;
    Ok(RawWorkerRenderResult {
        sandbox: stage1_env.sandbox,
        sandbox_detail: stage1_env.sandbox_detail,
        stage1: stage1_env.summary,
        stage2: stage2_env.result,
        tiles,
        worker_error: None,
        circuit_tripped: false,
    })
}

pub fn decode_raw_tiles(
    metas: &[TileMeta],
    pixel_format: PixelFormat,
    raw_pixels: &[u8],
) -> Result<Vec<RawTile>, String> {
    let bpp = match pixel_format {
        PixelFormat::Rgb8 => 3usize,
        PixelFormat::Bgra8 | PixelFormat::Rgba8 => 4usize,
    };
    let mut out = Vec::with_capacity(metas.len());
    for meta in metas {
        let end = meta
            .byte_offset
            .checked_add(meta.byte_len)
            .ok_or_else(|| "tile byte range overflow".to_owned())?;
        if end > raw_pixels.len() {
            return Err(format!(
                "tile {} range {}..{} out of bounds ({})",
                meta.index,
                meta.byte_offset,
                end,
                raw_pixels.len()
            ));
        }
        let expected_len = (meta.width_px as usize)
            .saturating_mul(meta.height_px as usize)
            .saturating_mul(bpp);
        if meta.width_px == 0 || meta.height_px == 0 || meta.byte_len != expected_len {
            return Err(format!("invalid {pixel_format:?} tile {} dimensions", meta.index));
        }
        out.push(RawTile {
            meta: meta.clone(),
            pixel_format,
            bytes: raw_pixels[meta.byte_offset..end].to_vec(),
        });
    }
    Ok(out)
}

fn read_pdf_preview_frame<R: Read>(stdout: R) -> Result<RawWorkerPdfPreviewResult, String> {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("read pdf preview frame failed: {e}"))?;
    if n == 0 {
        return Err("worker closed pipe before PDF preview response".to_owned());
    }
    let env: WorkerPdfPreviewEnvelope =
        serde_json::from_str(&line).map_err(|e| format!("parse PDF preview envelope: {e}"))?;
    if env.pixel_bytes_len > MAX_STAGE_PIXELS_BYTES {
        return Err("pdf preview returned oversized pixel payload".to_owned());
    }
    let mut raw_pixels = vec![0u8; env.pixel_bytes_len];
    if !raw_pixels.is_empty() {
        reader
            .read_exact(&mut raw_pixels)
            .map_err(|e| format!("truncated pdf tile buffer: {e}"))?;
    }
    let tiles = decode_raw_tiles(
        &env.result.tiles,
        env.result.pixel_format,
        &raw_pixels,
    )?;
    Ok(RawWorkerPdfPreviewResult {
        sandbox: env.sandbox,
        sandbox_detail: env.sandbox_detail,
        result: env.result,
        tiles,
    })
}

fn fallback_result(
    request_id: u64,
    sandbox: SandboxStatus,
    sandbox_detail: String,
    job: &RenderJobInput<'_>,
    pixel_format: PixelFormat,
    worker_error: Option<String>,
    circuit_tripped: bool,
) -> RawWorkerRenderResult {
    RawWorkerRenderResult {
        sandbox,
        sandbox_detail,
        stage1: Stage1Summary {
            request_id,
            subject: job.subject_hint.to_owned(),
            from_display: job.sender_hint.to_owned(),
            from_address: job.sender_hint.to_owned(),
            plain_text: job.plain_fallback.to_owned(),
            has_html: false,
            attachments: Vec::new(),
            remote_resource_count: 0,
            remote_image_urls: Vec::new(),
        },
        stage2: Stage2Result {
            request_id,
            stage: RenderStage::PlainTextEscapeHatch {
                reason: EscapeHatchReason::SandboxFailClosed,
            },
            document_height_px: 0,
            pixel_format,
            tiles: Vec::new(),
            links: Vec::<LinkHitTarget>::new(),
            text_boxes: Vec::new(),
        },
        tiles: Vec::new(),
        worker_error,
        circuit_tripped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_core::ScanState;
    use mail_core::ipc::{AttachmentMeta, TileMeta};

    #[test]
    fn decode_raw_tiles_validates_rgba8_and_bgra8_dimensions() {
        let meta = TileMeta {
            index: 0,
            y_px: 0,
            width_px: 4,
            height_px: 2,
            byte_offset: 0,
            byte_len: 32,
        };
        let bytes = vec![128u8; 32];
        let tiles = decode_raw_tiles(&[meta], PixelFormat::Rgba8, &bytes).expect("decode tiles");
        assert_eq!(tiles.len(), 1);
        assert_eq!(tiles[0].pixel_format, PixelFormat::Rgba8);
        assert_eq!(tiles[0].bytes.len(), 32);
    }

    #[test]
    fn read_worker_frames_parses_two_stage_stdio_payload() {
        let env1 = WorkerStage1Envelope {
            sandbox: SandboxStatus::Enforced,
            sandbox_detail: "unit".to_owned(),
            summary: Stage1Summary {
                request_id: 5,
                subject: "Sub".to_owned(),
                from_display: "Alice".to_owned(),
                from_address: "alice@example.invalid".to_owned(),
                plain_text: "Hello".to_owned(),
                has_html: true,
                attachments: vec![AttachmentMeta {
                    part_id: "0".to_owned(),
                    filename: "doc.pdf".to_owned(),
                    mime_type: "application/pdf".to_owned(),
                    size_bytes: 12,
                    has_bidi_override: false,
                    scan_state: ScanState::EngineVerifiedNoDetection,
                    scan_engine: None,
                    scan_detail: None,
                }],
                remote_resource_count: 1,
                remote_image_urls: Vec::new(),
            },
        };
        let env2 = WorkerStage2Envelope {
            result: Stage2Result {
                request_id: 5,
                stage: RenderStage::SanitizedHtmlTiles,
                document_height_px: 2,
                pixel_format: PixelFormat::Rgba8,
                tiles: vec![TileMeta {
                    index: 0,
                    y_px: 0,
                    width_px: 2,
                    height_px: 2,
                    byte_offset: 0,
                    byte_len: 16,
                }],
                links: Vec::new(),
                text_boxes: Vec::new(),
            },
            pixel_bytes_len: 16,
        };
        let mut wire = serde_json::to_vec(&env1).unwrap();
        wire.push(b'\n');
        wire.extend(serde_json::to_vec(&env2).unwrap());
        wire.push(b'\n');
        wire.extend(vec![255u8; 16]);

        let parsed = read_worker_frames(wire.as_slice()).expect("parse frames");
        assert_eq!(parsed.stage1.subject, "Sub");
        assert_eq!(parsed.tiles.len(), 1);
        assert_eq!(parsed.tiles[0].pixel_format, PixelFormat::Rgba8);
    }

    #[test]
    fn circuit_breaker_trips_after_two_missing_worker_failures() {
        let mut sup = WorkerSupervisor::with_worker_bin(PathBuf::from("/nonexistent/worker"));
        let empty_imgs = HashMap::new();
        let job = RenderJobInput {
            account_id: "a1",
            message_id: "m1",
            subject_hint: "S",
            sender_hint: "a@example.invalid",
            plain_fallback: "P",
            raw_eml: b"raw",
            viewport_width_px: 600,
            scale_factor_milli: 1000,
            allow_remote_content: false,
            resolved_remote_images: &empty_imgs,
            dark_mode_adapt: false,
        };
        let r1 = sup.render_message_with_format(&job, PixelFormat::Rgba8);
        assert!(!r1.circuit_tripped);
        assert_eq!(sup.account_isolation_rebuilds(), 0);
        let r2 = sup.render_message_with_format(&job, PixelFormat::Rgba8);
        assert!(r2.circuit_tripped);
        assert!(sup.is_tripped("m1"));

        sup.ensure_account_isolation("a2");
        assert_eq!(sup.account_isolation_rebuilds(), 1);
    }
}
