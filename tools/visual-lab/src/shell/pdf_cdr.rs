//! Pure-Rust streaming PDF CDR (`lopdf` 0.48 MIT + `hayro` 0.10 MIT/Apache-2.0) and zero-leak post-audit.

mod builder;
mod inspect;

pub use builder::StreamingPdfCdrBuilder;
pub use inspect::inspect_pdf;

use super::raster_clean::{MAX_RASTER_DIM, MAX_RASTER_PIXELS, validate_raster_dimensions};
use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        num::{f32_ceil_clamped, u32_to_f32},
        pdf_audit::{
            PdfPostAudit, PdfThreatReport, evaluate_cdr_audit, evaluate_cdr_audit_multipage,
        },
    },
};
use hayro::{
    PixmapSettings, RenderCache, RenderSettings, hayro_interpret::InterpreterSettings,
    hayro_syntax::{Pdf, page::Page},
    vello_cpu::color::palette::css::WHITE,
};
use lopdf::Document;
use std::sync::Arc;

/// Maximum cumulative rasterized pixels permitted across all pages of a single PDF document
/// (`64 MP` accommodates 16 A4 pages at `scale = 2.0` (~32 MP) while blocking giant-MediaBox OOMs).
pub const MAX_PDF_TOTAL_PIXELS: u64 = 64_000_000;

/// Streams a PDF page-by-page through `hayro` using the default [`MAX_PDF_TOTAL_PIXELS`] budget.
pub fn stream_pdf_pages<F>(
    raw: &[u8],
    scale: f32,
    max_pages: usize,
    on_page: F,
) -> Result<usize>
where
    F: FnMut(usize, RgbImageBuf) -> Result<()>,
{
    stream_pdf_pages_with_budget(raw, scale, max_pages, MAX_PDF_TOTAL_PIXELS, on_page)
}

/// Streams a PDF page-by-page through `hayro`, holding only one rasterized page in memory at a time.
/// Enforces page count, per-page dimension/pixel limits, and a cumulative `max_total_pixels` budget
/// BEFORE invoking `hayro::render` on any page.
pub fn stream_pdf_pages_with_budget<F>(
    raw: &[u8],
    scale: f32,
    max_pages: usize,
    max_total_pixels: u64,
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
    check_pdf_pixel_budget(page_list, scale, max_total_pixels)?;

    let cache = RenderCache::new();
    let interp = InterpreterSettings::default();
    let render_cfg = RenderSettings::default();
    let pix_cfg = PixmapSettings {
        x_scale: scale,
        y_scale: scale,
        bg_color: WHITE,
    };
    let mut rendered_pixels = 0_u64;
    for (idx, page) in page_list.iter().enumerate() {
        let pixmap = hayro::render(page, &cache, &interp, &render_cfg, &pix_cfg);
        let w = u32::from(pixmap.width());
        let h = u32::from(pixmap.height());
        let px_count = validate_raster_dimensions(w, h, MAX_RASTER_DIM, MAX_RASTER_PIXELS)?;
        rendered_pixels = rendered_pixels
            .checked_add(px_count)
            .ok_or(Failure::CanvasOverflow)?;
        if rendered_pixels > max_total_pixels {
            return Err(Failure::CanvasOverflow);
        }
        let cap = usize::from(pixmap.width())
            .checked_mul(usize::from(pixmap.height()))
            .and_then(|n| n.checked_mul(3))
            .ok_or(Failure::CanvasOverflow)?;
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

fn check_pdf_pixel_budget(pages: &[Page<'_>], scale: f32, max_total_pixels: u64) -> Result<()> {
    if !scale.is_finite() || scale <= 0.0 {
        return Err(Failure::Ocr);
    }
    let max_dim_f = u32_to_f32(MAX_RASTER_DIM);
    let mut total_pixels = 0_u64;
    for page in pages {
        let (raw_w, raw_h) = page.render_dimensions();
        if !raw_w.is_finite() || !raw_h.is_finite() || raw_w <= 0.0 || raw_h <= 0.0 {
            return Err(Failure::CanvasOverflow);
        }
        let scaled_w = raw_w * scale;
        let scaled_h = raw_h * scale;
        if !scaled_w.is_finite()
            || !scaled_h.is_finite()
            || scaled_w < 1.0
            || scaled_h < 1.0
            || scaled_w > max_dim_f
            || scaled_h > max_dim_f
        {
            return Err(Failure::CanvasOverflow);
        }
        let est_w = f32_ceil_clamped(scaled_w, MAX_RASTER_DIM);
        let est_h = f32_ceil_clamped(scaled_h, MAX_RASTER_DIM);
        let page_pixels =
            validate_raster_dimensions(est_w, est_h, MAX_RASTER_DIM, MAX_RASTER_PIXELS)?;
        total_pixels = total_pixels
            .checked_add(page_pixels)
            .ok_or(Failure::CanvasOverflow)?;
        if total_pixels > max_total_pixels {
            return Err(Failure::CanvasOverflow);
        }
    }
    Ok(())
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
