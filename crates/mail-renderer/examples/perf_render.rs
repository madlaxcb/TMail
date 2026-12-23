use mail_core::{PixelFormat, SandboxStatus};
use mail_renderer::pipeline::{extract_stage1, render_stage2_tiles};
use std::time::Instant;

fn main() {
    let mut rows = String::new();
    for i in 0..80 {
        rows.push_str(&format!(
            "<tr><td style=\"padding:6px;border-bottom:1px solid rgb(221,221,221);\"><b>Item #{i}</b> 安全核验</td><td><a href=\"https://example.org/doc/{i}\">Inspect report #{i}</a></td></tr>\n"
        ));
    }
    let raw_eml = format!(
        "From: Ops <ops@example.org>\r\nSubject: Complex HTML Benchmark\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
         <html><body><h1>安全巡检报告 (CJK + Table)</h1><table>{rows}</table></body></html>"
    );

    let t1 = Instant::now();
    let stage1 = extract_stage1(1, raw_eml.as_bytes());
    let s1_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let html = stage1.html_body.as_deref().unwrap_or("");
    let t2 = Instant::now();
    let tiles = render_stage2_tiles(
        1,
        SandboxStatus::Enforced,
        html,
        760,
        1000,
        PixelFormat::Bgra8,
        false,
    );
    let s2_ms = t2.elapsed().as_secs_f64() * 1000.0;

    println!(
        "perf_render: stage1_ms={s1_ms:.2} stage2_tiles_ms={s2_ms:.2} tiles={} height_px={} links={} text_boxes={}",
        tiles.result.tiles.len(),
        tiles.result.document_height_px,
        tiles.result.links.len(),
        tiles.result.text_boxes.len()
    );
}
