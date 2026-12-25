//! Post-packaging emitted-PDF & emitted-PNG byte verification (re-rasterize + re-OCR +
//! short-span leak check + redacted-box pixel variance / solid-fill check).

use super::super::{
    barcode_io::scan_barcodes,
    ort_ocr::OnnxOcrEngine,
    ort_vision::OnnxVisionGuard,
    pdf_cdr::stream_pdf_pages,
    raster_clean::{MAX_RASTER_DIM, MAX_RASTER_PIXELS, decode_raster_bounded},
};
use crate::{
    Result,
    domain::{
        barcode::BarcodeVerdict,
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{OcrGateConfig, OcrVerdict},
        pdf_audit::{
            ApprovedSafeLine, EmittedPageVerifyInput, EmittedPdfVerifyReport,
            map_rect_between_dims, tally_emitted_pdf_verification,
            text_contains_blocked_context_needle, text_contains_sensitive_needle,
            verify_mask_boxes_pixels,
        },
        visual_vault::RenderedMaskBox,
    },
};

/// Lightweight per-page verification metadata recorded during streaming PDF sanitization
/// (holds only bounding boxes & sensitive needles, never raw page RGB buffers).
#[derive(Clone, Debug)]
pub struct PageRedactionExpectation {
    pub masked_width: u32,
    pub masked_height: u32,
    pub rendered_boxes: Vec<RenderedMaskBox>,
    pub sensitive_needles: Vec<String>,
    pub blocked_context_needles: Vec<String>,
    pub approved_safe_lines: Vec<ApprovedSafeLine>,
}

/// Owned verification targets for [`verify_emitted_pdf_bytes`] (P5).
#[derive(Clone, Debug)]
pub struct PdfVerifySpec {
    pub expected_pages: usize,
    pub max_pages: usize,
    pub render_scale: f32,
    pub pages: Vec<PageRedactionExpectation>,
    pub extra_canaries: Vec<String>,
}

fn open_ocr_gate() -> OcrGateConfig {
    OcrGateConfig {
        min_median_conf: 0.0,
        min_line_conf: 0.0,
        min_char_conf: 0.0,
        max_low_conf_ratio: 1.0,
        min_sharpness: 0.0,
    }
}

/// Re-rasterizes the actual emitted `cdr_pdf` bytes page-by-page, runs OCR on every page
/// (counting unreadable pages and missing expectations separately and failing closed), checks short
/// Gate-2 redacted spans (`>= 3` alnum) and masked PII/secret needles, verifies collapsed pixel
/// variance / solid fill across every redacted bounding box, and runs face/barcode detection
/// unconditionally on every emitted page.
pub fn verify_emitted_pdf_bytes(
    cdr_pdf: &[u8],
    spec: &PdfVerifySpec,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
) -> Result<EmittedPdfVerifyReport> {
    let open = open_ocr_gate();
    let mut inputs = Vec::with_capacity(spec.expected_pages);

    let streamed = stream_pdf_pages(cdr_pdf, spec.render_scale, spec.max_pages, |idx, rpage| {
        let (verdict, _) = ocr.run_page(&rpage, open)?;
        let input = build_page_verify_input(
            verdict,
            &rpage,
            spec.pages.get(idx),
            &spec.extra_canaries,
            vision,
        )?;
        inputs.push(input);
        Ok(())
    })?;

    let mut report = tally_emitted_pdf_verification(&inputs, spec.expected_pages);
    if spec.pages.len() != streamed || spec.pages.len() != spec.expected_pages {
        let mismatch = spec
            .pages
            .len()
            .abs_diff(streamed)
            .max(spec.pages.len().abs_diff(spec.expected_pages))
            .max(1);
        report.missing_expectations = report.missing_expectations.max(mismatch);
        report.text_leaks = None;
        report.all_pages_verified = false;
    }
    Ok(report)
}

fn build_page_verify_input(
    verdict: OcrVerdict,
    rpage: &RgbImageBuf,
    exp: Option<&PageRedactionExpectation>,
    extra_canaries: &[String],
    vision: &mut OnnxVisionGuard,
) -> Result<EmittedPageVerifyInput> {
    let faces_after = vision.detect_faces(rpage, 0.55)?.len();
    let barcodes_after = count_remaining_barcodes(rpage)?;
    let Some(e) = exp else {
        return Ok(EmittedPageVerifyInput {
            expectation_present: false,
            verdict,
            needles: extra_canaries.to_vec(),
            blocked_context_needles: Vec::new(),
            mapped_redacted_boxes: Vec::new(),
            mapped_safe_lines: Vec::new(),
            pixel_audit: verify_mask_boxes_pixels(rpage, rpage.width, rpage.height, &[]),
            faces_after,
            barcodes_after,
        });
    };
    let pixel_audit =
        verify_mask_boxes_pixels(rpage, e.masked_width, e.masked_height, &e.rendered_boxes);
    let mapped_redacted_boxes: Vec<Rect> = e
        .rendered_boxes
        .iter()
        .filter_map(|b| {
            map_rect_between_dims(
                b.bbox,
                (e.masked_width, e.masked_height),
                (rpage.width, rpage.height),
            )
        })
        .collect();
    let mapped_safe_lines: Vec<ApprovedSafeLine> = e
        .approved_safe_lines
        .iter()
        .filter_map(|s| {
            map_rect_between_dims(
                s.bbox,
                (e.masked_width, e.masked_height),
                (rpage.width, rpage.height),
            )
            .map(|bbox| ApprovedSafeLine {
                bbox,
                text: s.text.clone(),
            })
        })
        .collect();
    let needles = merge_needles(&e.sensitive_needles, extra_canaries);
    let blocked_context_needles: Vec<String> = e
        .blocked_context_needles
        .iter()
        .filter(|bn| {
            let low = bn.to_lowercase();
            !needles.iter().any(|n| n.to_lowercase() == low)
        })
        .cloned()
        .collect();
    Ok(EmittedPageVerifyInput {
        expectation_present: true,
        verdict,
        needles,
        blocked_context_needles,
        mapped_redacted_boxes,
        mapped_safe_lines,
        pixel_audit,
        faces_after,
        barcodes_after,
    })
}

/// Decodes the actual emitted PNG bytes and verifies mask-box pixel integrity, unconditional
/// face/barcode absence, and post-redaction OCR absence of every sensitive needle (`>= 3` alnum).
pub fn verify_emitted_png_bytes(
    png_bytes: &[u8],
    exp: &PageRedactionExpectation,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
) -> Result<bool> {
    let decoded = decode_raster_bounded(png_bytes, MAX_RASTER_DIM, MAX_RASTER_PIXELS)?;
    let pixel_audit = verify_mask_boxes_pixels(
        &decoded,
        exp.masked_width,
        exp.masked_height,
        &exp.rendered_boxes,
    );
    if pixel_audit.failed_boxes > 0 {
        return Ok(false);
    }
    if !vision.detect_faces(&decoded, 0.55)?.is_empty() {
        return Ok(false);
    }
    if count_remaining_barcodes(&decoded)? > 0 {
        return Ok(false);
    }
    if !exp.sensitive_needles.is_empty() || !exp.blocked_context_needles.is_empty() {
        let (verdict, _) = ocr.run_page(&decoded, open_ocr_gate())?;
        let OcrVerdict::Readable(doc) = verdict else {
            return Ok(false);
        };
        let boxes: Vec<Rect> = exp.rendered_boxes.iter().map(|b| b.bbox).collect();
        for needle in &exp.sensitive_needles {
            if text_contains_sensitive_needle(&doc, needle, &boxes) {
                return Ok(false);
            }
        }
        for needle in &exp.blocked_context_needles {
            if text_contains_blocked_context_needle(&doc, needle, &boxes, &exp.approved_safe_lines)
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn count_remaining_barcodes(img: &RgbImageBuf) -> Result<usize> {
    match scan_barcodes(img, &[])? {
        BarcodeVerdict::Clear(list) => Ok(list.len()),
        BarcodeVerdict::FailClosedCorruptPattern { suspected_boxes } => {
            Ok(suspected_boxes.len().max(1))
        }
    }
}

fn merge_needles(page_needles: &[String], extra: &[String]) -> Vec<String> {
    let mut merged = page_needles.to_vec();
    for item in extra {
        let lower = item.to_lowercase();
        if !merged.iter().any(|existing| existing.to_lowercase() == lower) {
            merged.push(item.clone());
        }
    }
    merged
}
