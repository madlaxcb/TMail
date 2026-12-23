//! GPUI adapter wrapping `mail_app_host::worker_client::WorkerSupervisor` and
//! uploading `PixelFormat::Bgra8` tiles into `gpui::RenderImage`.

use gpui::RenderImage;
use image::{Frame, ImageBuffer, Rgba};
use mail_app_host::worker_client::{
    RawTile, RawWorkerPdfPreviewResult, RawWorkerRenderResult, WorkerSupervisor as CoreSupervisor,
};
use mail_core::PixelFormat;
use mail_core::SandboxStatus;
use mail_core::ipc::{PdfPreviewResult, Stage1Summary, Stage2Result, TileMeta};
use std::sync::Arc;

pub use mail_app_host::worker_client::{PdfPreviewJobInput, RenderJobInput};

/// One rasterized 512 px tile ready for direct GPU upload via `gpui::img`.
#[derive(Clone)]
pub struct DecodedTile {
    pub meta: TileMeta,
    pub image: Arc<RenderImage>,
}

/// Complete host-side result from dispatching one email through `tmail-content-worker`.
#[derive(Clone)]
pub struct WorkerRenderResult {
    pub sandbox: SandboxStatus,
    pub sandbox_detail: String,
    pub stage1: Stage1Summary,
    pub stage2: Stage2Result,
    pub tiles: Vec<DecodedTile>,
    pub worker_error: Option<String>,
    pub circuit_tripped: bool,
}

/// Host-side decoded result of sandboxed PDF preview.
#[derive(Clone)]
pub struct WorkerPdfPreviewResult {
    pub sandbox: SandboxStatus,
    pub sandbox_detail: String,
    pub result: PdfPreviewResult,
    pub tiles: Vec<DecodedTile>,
}

pub struct WorkerSupervisor(CoreSupervisor);

impl WorkerSupervisor {
    pub fn discover() -> Self {
        Self(CoreSupervisor::discover())
    }

    #[cfg(test)]
    pub fn with_worker_bin(worker_bin: std::path::PathBuf) -> Self {
        Self(CoreSupervisor::with_worker_bin(worker_bin))
    }

    #[cfg(test)]
    pub fn account_isolation_rebuilds(&self) -> u64 {
        self.0.account_isolation_rebuilds()
    }

    pub fn ensure_account_isolation(&mut self, account_id: &str) {
        self.0.ensure_account_isolation(account_id);
    }

    #[cfg(test)]
    pub fn is_tripped(&self, message_id: &str) -> bool {
        self.0.is_tripped(message_id)
    }

    pub fn reset_breaker(&mut self, message_id: &str) {
        self.0.reset_breaker(message_id);
    }

    pub fn render_message(&mut self, job: &RenderJobInput<'_>) -> WorkerRenderResult {
        let raw: RawWorkerRenderResult = self.0.render_message_with_format(job, PixelFormat::Bgra8);
        let (tiles, worker_error) = match upload_raw_tiles(raw.tiles) {
            Ok(t) => (t, raw.worker_error),
            Err(e) => (Vec::new(), Some(e)),
        };
        WorkerRenderResult {
            sandbox: raw.sandbox,
            sandbox_detail: raw.sandbox_detail,
            stage1: raw.stage1,
            stage2: raw.stage2,
            tiles,
            worker_error,
            circuit_tripped: raw.circuit_tripped,
        }
    }

    pub fn preview_pdf_attachment(
        &mut self,
        job: &PdfPreviewJobInput<'_>,
    ) -> Result<WorkerPdfPreviewResult, String> {
        let raw: RawWorkerPdfPreviewResult = self
            .0
            .preview_pdf_attachment_with_format(job, PixelFormat::Bgra8)?;
        Ok(WorkerPdfPreviewResult {
            sandbox: raw.sandbox,
            sandbox_detail: raw.sandbox_detail,
            result: raw.result,
            tiles: upload_raw_tiles(raw.tiles)?,
        })
    }
}

fn upload_raw_tiles(raw_tiles: Vec<RawTile>) -> Result<Vec<DecodedTile>, String> {
    let mut out = Vec::with_capacity(raw_tiles.len());
    for raw in raw_tiles {
        let buffer: ImageBuffer<Rgba<u8>, Vec<u8>> =
            ImageBuffer::from_raw(raw.meta.width_px, raw.meta.height_px, raw.bytes)
                .ok_or_else(|| format!("failed to wrap tile {} pixel buffer", raw.meta.index))?;
        let image = Arc::new(RenderImage::new([Frame::new(buffer)]));
        out.push(DecodedTile {
            meta: raw.meta,
            image,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_app_host::worker_client::decode_raw_tiles;
    use std::collections::HashMap;
    use std::path::PathBuf;

    #[test]
    fn decode_tiles_wraps_bgra8_bytes_into_render_image() {
        let meta = TileMeta {
            index: 0,
            y_px: 0,
            width_px: 4,
            height_px: 2,
            byte_offset: 0,
            byte_len: 32,
        };
        let bytes = vec![128u8; 32];
        let raw = decode_raw_tiles(&[meta], PixelFormat::Bgra8, &bytes).expect("decode tiles");
        let tiles = upload_raw_tiles(raw).expect("upload render image");
        assert_eq!(tiles.len(), 1);
        assert_eq!(tiles[0].image.size(0).width.0, 4);
        assert_eq!(tiles[0].image.size(0).height.0, 2);
    }

    #[test]
    fn gpui_supervisor_circuit_breaker_and_isolation_work() {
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
        let r1 = sup.render_message(&job);
        assert!(!r1.circuit_tripped);
        let r2 = sup.render_message(&job);
        assert!(r2.circuit_tripped);
        assert!(sup.is_tripped("m1"));
        sup.ensure_account_isolation("a2");
        assert_eq!(sup.account_isolation_rebuilds(), 1);
    }
}
