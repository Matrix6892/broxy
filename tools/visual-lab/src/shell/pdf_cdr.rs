//! Pure-Rust streaming PDF CDR (`lopdf` 0.48 MIT + `hayro` 0.10 MIT/Apache-2.0) and zero-leak post-audit.

mod builder;
mod inspect;

pub use builder::StreamingPdfCdrBuilder;
pub use inspect::inspect_pdf;

use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        pdf_audit::{
            PdfPostAudit, PdfThreatReport, evaluate_cdr_audit, evaluate_cdr_audit_multipage,
        },
    },
};
use hayro::{
    PixmapSettings, RenderCache, RenderSettings, hayro_interpret::InterpreterSettings,
    hayro_syntax::Pdf, vello_cpu::color::palette::css::WHITE,
};
use lopdf::Document;
use std::sync::Arc;

/// Streams a PDF page-by-page through `hayro`, holding only one rasterized page in memory at a time.
/// Fails closed if the document has `0` pages or exceeds `max_pages`.
pub fn stream_pdf_pages<F>(
    raw: &[u8],
    scale: f32,
    max_pages: usize,
    mut on_page: F,
) -> Result<usize>
where
    F: FnMut(usize, RgbImageBuf) -> Result<()>,
{
    let pdf = Pdf::new(Arc::new(raw.to_vec())).map_err(|_| Failure::Ocr)?;
    let page_list = pdf.pages();
    let total = page_list.len();
    if total == 0 || total > max_pages {
        return Err(Failure::Ocr);
    }
    let cache = RenderCache::new();
    let interp = InterpreterSettings::default();
    let render_cfg = RenderSettings::default();
    let pix_cfg = PixmapSettings {
        x_scale: scale,
        y_scale: scale,
        bg_color: WHITE,
    };
    for (idx, page) in page_list.iter().enumerate() {
        let pixmap = hayro::render(page, &cache, &interp, &render_cfg, &pix_cfg);
        let w = u32::from(pixmap.width());
        let h = u32::from(pixmap.height());
        let cap = usize::from(pixmap.width()) * usize::from(pixmap.height()) * 3;
        let mut rgb = Vec::with_capacity(cap);
        for px in pixmap.data() {
            rgb.push(px.r);
            rgb.push(px.g);
            rgb.push(px.b);
        }
        on_page(idx, RgbImageBuf::from_raw(w, h, rgb)?)?;
    }
    Ok(total)
}

/// Rasterizes every page of a PDF into RGB buffers (convenience wrapper over [`stream_pdf_pages`]).
pub fn rasterize_pdf(raw: &[u8], scale: f32) -> Result<Vec<RgbImageBuf>> {
    let mut pages = Vec::new();
    let _count = stream_pdf_pages(raw, scale, 64, |_idx, img| {
        pages.push(img);
        Ok(())
    })?;
    Ok(pages)
}

/// Rebuilds a fresh image-only PDF with zero text operators, zero metadata, and a single `startxref`.
pub fn build_image_only_pdf(pages: &[RgbImageBuf]) -> Result<Vec<u8>> {
    let mut builder = StreamingPdfCdrBuilder::new();
    for img in pages {
        builder.append_page(img)?;
    }
    builder.finish()
}

/// Re-parses rebuilt PDF, decompresses every stream, and checks 0 threats and 0 canary bytes.
pub fn audit_cdr_pdf(raw: &[u8], canaries: &[&str]) -> Result<PdfPostAudit> {
    let (structure, streams) = collect_pdf_streams(raw)?;
    Ok(evaluate_cdr_audit(structure, raw, &streams, canaries))
}

/// Re-parses multi-page CDR PDF and verifies exact page count, 0 threats, 0 text ops, 0 canaries.
pub fn audit_cdr_pdf_pages(
    raw: &[u8],
    expected_pages: usize,
    canaries: &[&str],
) -> Result<PdfPostAudit> {
    let (structure, streams) = collect_pdf_streams(raw)?;
    Ok(evaluate_cdr_audit_multipage(
        structure,
        expected_pages,
        raw,
        &streams,
        canaries,
    ))
}

fn collect_pdf_streams(raw: &[u8]) -> Result<(PdfThreatReport, Vec<Vec<u8>>)> {
    let structure = inspect_pdf(raw)?;
    let doc = Document::load_mem(raw).map_err(|_| Failure::Ocr)?;
    let mut streams = Vec::new();
    for obj in doc.objects.values() {
        if let Ok(stream) = obj.as_stream() {
            if let Ok(plain) = stream.decompressed_content() {
                streams.push(plain);
            } else {
                streams.push(stream.content.clone());
            }
        }
    }
    Ok((structure, streams))
}
