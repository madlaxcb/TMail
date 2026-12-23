//! IPC message types exchanged between the desktop host and the
//! sandboxed content-worker, plus per-message circuit breaker state.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Request dispatched to `tmail-content-worker` over the control pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderRequest {
    pub request_id: u64,
    pub account_id: String,
    pub message_id: String,
    pub shm_token: String,
    pub raw_byte_len: usize,
    pub viewport_width_px: u32,
    pub scale_factor_milli: u32,
    pub pixel_format: crate::PixelFormat,
    pub allow_remote_content: bool,
    /// Safe bitmap Data URIs fetched and decoded by the host privacy proxy (never by worker).
    #[serde(default)]
    pub resolved_remote_images: HashMap<String, String>,
    /// V1.5-A reversible dark-mode HTML color remapping toggle (WCAG AA >= 4.55:1).
    #[serde(default)]
    pub dark_mode_adapt: bool,
}

/// Attachment metadata extracted during Stage 1 inside the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub part_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub has_bidi_override: bool,
    pub scan_state: crate::ScanState,
    #[serde(default)]
    pub scan_engine: Option<String>,
    #[serde(default)]
    pub scan_detail: Option<String>,
}

/// Stage 1 output: safe plain-text escape hatch + attachment metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage1Summary {
    pub request_id: u64,
    pub subject: String,
    pub from_display: String,
    pub from_address: String,
    pub plain_text: String,
    pub has_html: bool,
    pub attachments: Vec<AttachmentMeta>,
    pub remote_resource_count: u32,
    #[serde(default)]
    pub remote_image_urls: Vec<String>,
}

/// Normalized (`0.0..=1.0`) bounding rectangle for UI overlay hit-testing.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NormalizedRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Hyperlink hit target returned by the worker for UI overlay rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkHitTarget {
    pub bounds: NormalizedRect,
    pub href: String,
    pub display_text: String,
    pub text_host_mismatch: bool,
    pub is_homograph_punycode: bool,
}

/// Shared-memory raster tile descriptor (512 px physical height slices).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TileMeta {
    pub index: u32,
    pub y_px: u32,
    pub width_px: u32,
    pub height_px: u32,
    pub byte_offset: usize,
    pub byte_len: usize,
}

/// Normalized text span box returned by Stage 2 for zero-reraster UI overlay `Ctrl+F` & selection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TextSpanBox {
    pub bounds: NormalizedRect,
    pub text: String,
}

/// Stage 2 output: sanitized raster tiles and overlay hit-test metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stage2Result {
    pub request_id: u64,
    pub stage: crate::RenderStage,
    pub document_height_px: u32,
    pub pixel_format: crate::PixelFormat,
    pub tiles: Vec<TileMeta>,
    pub links: Vec<LinkHitTarget>,
    #[serde(default)]
    pub text_boxes: Vec<TextSpanBox>,
}

/// Control-pipe envelope emitted by `tmail-content-worker` immediately after Stage 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerStage1Envelope {
    pub sandbox: crate::SandboxStatus,
    pub sandbox_detail: String,
    pub summary: Stage1Summary,
}

/// Control-pipe envelope emitted by `tmail-content-worker` immediately before raw tile bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerStage2Envelope {
    pub result: Stage2Result,
    pub pixel_bytes_len: usize,
}

/// Request dispatched to `tmail-content-worker --pdf-preview-stdio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfPreviewRequest {
    pub request_id: u64,
    pub account_id: String,
    pub attachment_id: String,
    pub filename: String,
    pub raw_byte_len: usize,
    pub viewport_width_px: u32,
    pub scale_factor_milli: u32,
    pub pixel_format: crate::PixelFormat,
    #[serde(default)]
    pub dark_mode_adapt: bool,
}

/// Result emitted by `tmail-content-worker --pdf-preview-stdio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfPreviewResult {
    pub request_id: u64,
    pub stage: crate::RenderStage,
    pub page_count: u32,
    pub pdf_version: String,
    #[serde(default)]
    pub stripped_threats: Vec<String>,
    #[serde(default)]
    pub extracted_text: String,
    pub document_height_px: u32,
    pub pixel_format: crate::PixelFormat,
    pub tiles: Vec<TileMeta>,
}

/// Control-pipe envelope emitted by `tmail-content-worker` for sandboxed PDF preview,
/// immediately followed by `pixel_bytes_len` raw tile bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerPdfPreviewEnvelope {
    pub sandbox: crate::SandboxStatus,
    pub sandbox_detail: String,
    pub result: PdfPreviewResult,
    pub pixel_bytes_len: usize,
}

/// Request dispatched to `tmail-content-worker --extract-attachments-stdio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractAttachmentsRequest {
    pub request_id: u64,
    pub shm_token: String,
    pub raw_byte_len: usize,
    /// Optional filter; when empty, extracts all attachments up to worker byte limits.
    #[serde(default)]
    pub target_part_ids: Vec<String>,
}

/// Metadata slice for one attachment payload returned by `--extract-attachments-stdio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedAttachmentItem {
    pub part_id: String,
    pub filename: String,
    pub mime_type: String,
    pub byte_offset: usize,
    pub byte_len: usize,
    #[serde(default)]
    pub truncated_or_skipped: bool,
}

/// Control-pipe envelope emitted by `tmail-content-worker --extract-attachments-stdio`,
/// immediately followed by `payload_bytes_len` concatenated raw attachment bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerExtractAttachmentsEnvelope {
    pub sandbox: crate::SandboxStatus,
    pub sandbox_detail: String,
    pub items: Vec<ExtractedAttachmentItem>,
    pub payload_bytes_len: usize,
}

/// Tracks per-message worker crashes/timeouts and trips after 2 failures.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CircuitBreakerState {
    failures: HashMap<String, u8>,
}

impl CircuitBreakerState {
    /// Number of failures tolerated per message before tripping.
    const TRIP_THRESHOLD: u8 = 2;

    pub fn new() -> Self {
        Self::default()
    }

    /// Records one render failure for `message_id`.
    /// Returns `true` once the accumulated failure count trips the breaker.
    pub fn record_failure(&mut self, message_id: &str) -> bool {
        let count = self.failures.entry(message_id.to_owned()).or_insert(0);
        *count = count.saturating_add(1);
        *count >= Self::TRIP_THRESHOLD
    }

    /// Returns `true` when `message_id` has tripped into plain-text-only fallback.
    pub fn is_tripped(&self, message_id: &str) -> bool {
        self.failures
            .get(message_id)
            .is_some_and(|count| *count >= Self::TRIP_THRESHOLD)
    }

    /// Clears the failure record when the user explicitly requests a retry.
    pub fn reset(&mut self, message_id: &str) {
        self.failures.remove(message_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_request_json_roundtrip() {
        let original = RenderRequest {
            request_id: 42,
            account_id: "account-primary".to_owned(),
            message_id: "message-seven".to_owned(),
            shm_token: "shm-token-shared".to_owned(),
            raw_byte_len: 4096,
            viewport_width_px: 800,
            scale_factor_milli: 1000,
            pixel_format: crate::PixelFormat::Bgra8,
            allow_remote_content: false,
            resolved_remote_images: HashMap::new(),
            dark_mode_adapt: false,
        };
        let json = serde_json::to_string(&original).expect("serialize RenderRequest");
        let decoded: RenderRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(original, decoded);
    }

    #[test]
    fn stage1_summary_json_roundtrip() {
        let original = Stage1Summary {
            request_id: 42,
            subject: "Quarterly report".to_owned(),
            from_display: "Alice Example".to_owned(),
            from_address: "alice@example.invalid".to_owned(),
            plain_text: "Hello from the plain text body.".to_owned(),
            has_html: true,
            attachments: vec![AttachmentMeta {
                part_id: "part-two".to_owned(),
                filename: "report.pdf".to_owned(),
                mime_type: "application/pdf".to_owned(),
                size_bytes: 1048576,
                has_bidi_override: false,
                scan_state: crate::ScanState::EngineVerifiedNoDetection,
                scan_engine: Some("Defender".to_owned()),
                scan_detail: None,
            }],
            remote_resource_count: 3,
            remote_image_urls: vec!["https://assets.example.invalid/logo.png".to_owned()],
        };
        let json = serde_json::to_string(&original).expect("serialize Stage1Summary");
        let decoded: Stage1Summary = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(original, decoded);
    }

    #[test]
    fn stage2_result_json_roundtrip() {
        let original = Stage2Result {
            request_id: 42,
            stage: crate::RenderStage::SanitizedHtmlTiles,
            document_height_px: 2400,
            pixel_format: crate::PixelFormat::Bgra8,
            tiles: vec![TileMeta {
                index: 0,
                y_px: 0,
                width_px: 800,
                height_px: 512,
                byte_offset: 0,
                byte_len: 1638400,
            }],
            links: vec![LinkHitTarget {
                bounds: NormalizedRect {
                    x: 0.25,
                    y: 0.5,
                    width: 0.125,
                    height: 0.03125,
                },
                href: "https://example.invalid/link".to_owned(),
                display_text: "Read more".to_owned(),
                text_host_mismatch: true,
                is_homograph_punycode: false,
            }],
            text_boxes: vec![TextSpanBox {
                bounds: NormalizedRect {
                    x: 0.1,
                    y: 0.1,
                    width: 0.8,
                    height: 0.05,
                },
                text: "Quarterly security update".to_owned(),
            }],
        };
        let json = serde_json::to_string(&original).expect("serialize Stage2Result");
        let decoded: Stage2Result = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(original, decoded);
    }

    #[test]
    fn circuit_breaker_trips_at_two_failures() {
        let mut breaker = CircuitBreakerState::new();
        assert!(!breaker.record_failure("message-seven"));
        assert!(!breaker.is_tripped("message-seven"));
        assert!(breaker.record_failure("message-seven"));
        assert!(breaker.is_tripped("message-seven"));
        assert!(!breaker.is_tripped("message-other"));
        breaker.reset("message-seven");
        assert!(!breaker.is_tripped("message-seven"));
    }

    #[test]
    fn pdf_preview_ipc_json_roundtrip() {
        let req = PdfPreviewRequest {
            request_id: 9,
            account_id: "acct-1".to_owned(),
            attachment_id: "att-pdf-1".to_owned(),
            filename: "invoice.pdf".to_owned(),
            raw_byte_len: 1024,
            viewport_width_px: 720,
            scale_factor_milli: 1000,
            pixel_format: crate::PixelFormat::Bgra8,
            dark_mode_adapt: true,
        };
        let req_json = serde_json::to_string(&req).unwrap();
        assert_eq!(serde_json::from_str::<PdfPreviewRequest>(&req_json).unwrap(), req);

        let env = WorkerPdfPreviewEnvelope {
            sandbox: crate::SandboxStatus::Enforced,
            sandbox_detail: "ok".to_owned(),
            result: PdfPreviewResult {
                request_id: 9,
                stage: crate::RenderStage::SanitizedHtmlTiles,
                page_count: 2,
                pdf_version: "1.7".to_owned(),
                stripped_threats: vec!["/JavaScript".to_owned()],
                extracted_text: "Page 1".to_owned(),
                document_height_px: 512,
                pixel_format: crate::PixelFormat::Bgra8,
                tiles: Vec::new(),
            },
            pixel_bytes_len: 0,
        };
        let env_json = serde_json::to_string(&env).unwrap();
        assert_eq!(
            serde_json::from_str::<WorkerPdfPreviewEnvelope>(&env_json).unwrap(),
            env
        );
    }
}
