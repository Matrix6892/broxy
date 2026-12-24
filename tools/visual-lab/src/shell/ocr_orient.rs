//! Automatic 0° / 90° / 180° / 270° scan orientation recovery before fail-closed rejection.

use super::{
    barcode_io::scan_barcodes,
    dinov2_io::Dinov2VisualGuard,
    ort_ocr::{OcrTimings, OnnxOcrEngine},
    ort_vision::OnnxVisionGuard,
};
use crate::{
    Result,
    domain::{
        barcode::{BarcodeVerdict, DecodedBarcode},
        dinov2_guard::Dinov2AnomalyScore,
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{OcrBlockReason, OcrDocument, OcrGateConfig, OcrVerdict},
        vision_post::VisualDetection,
    },
};

/// Result of upright orientation recovery + visual/barcode/OCR scan on one page.
pub struct OrientedPageScan {
    pub image: RgbImageBuf,
    pub rotation_deg: u16,
    pub ocr_doc: OcrDocument,
    pub ocr_time: OcrTimings,
    pub barcodes: Vec<DecodedBarcode>,
    pub faces: Vec<VisualDetection>,
    pub stamps_sigs_nn: Vec<VisualDetection>,
    pub residual_graphics: Vec<VisualDetection>,
    pub dinov2: Option<(Dinov2AnomalyScore, u128)>,
}

/// Fail-closed outcome of orientation-aware page inspection.
pub enum OrientOutcome {
    Readable(Box<OrientedPageScan>),
    FailClosed(&'static str),
}

/// Inspects a page at `0°`; if OCR reports low confidence or empty text (and sharpness is adequate),
/// retries `90°`, `180°`, and `270°` clockwise before failing closed.
pub fn scan_page_with_autorotate(
    img: &RgbImageBuf,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    dinov2: Option<&mut Dinov2VisualGuard>,
    run_rf_detr: bool,
    gate: OcrGateConfig,
) -> Result<OrientOutcome> {
    if img.laplacian_variance() < gate.min_sharpness {
        return Ok(OrientOutcome::FailClosed("low_sharpness"));
    }
    let mut dinov2 = dinov2;
    for turns in 0_u8..4 {
        let candidate = img.rotate_cw(turns)?;
        let (faces, stamps_sigs_nn, _, _) = vision.scan_neural(&candidate, run_rf_detr)?;
        let face_boxes: Vec<Rect> = faces.iter().map(|d| d.bbox).collect();
        let barcodes = match scan_barcodes(&candidate, &face_boxes)? {
            BarcodeVerdict::Clear(list) => list,
            BarcodeVerdict::FailClosedCorruptPattern { .. } => {
                return Ok(OrientOutcome::FailClosed("corrupt_barcode"));
            }
        };
        let non_text = collect_non_text_boxes(&barcodes, &faces, &stamps_sigs_nn);
        let ocr_input = blank_boxes(&candidate, &non_text);
        let (ocr_verdict, ocr_time) = ocr.run_page(&ocr_input, gate)?;
        match ocr_verdict {
            OcrVerdict::Readable(ocr_doc) => {
                let mut cleared = non_text;
                cleared.extend(ocr_doc.lines.iter().map(|l| l.bbox));
                let (residual_graphics, _) = OnnxVisionGuard::scan_residual(&candidate, &cleared)?;
                cleared.extend(residual_graphics.iter().map(|d| d.bbox));
                let dinov2_out = match dinov2.as_deref_mut() {
                    Some(guard) => {
                        let residual_canvas = blank_boxes(&candidate, &cleared);
                        Some(guard.scan_residual_anomaly(&residual_canvas)?)
                    }
                    None => None,
                };
                let rotation_deg = u16::from(turns) * 90;
                return Ok(OrientOutcome::Readable(Box::new(OrientedPageScan {
                    image: candidate,
                    rotation_deg,
                    ocr_doc,
                    ocr_time,
                    barcodes,
                    faces,
                    stamps_sigs_nn,
                    residual_graphics,
                    dinov2: dinov2_out,
                })));
            }
            OcrVerdict::FailClosed(OcrBlockReason::LowSharpness) => {
                return Ok(OrientOutcome::FailClosed("low_sharpness"));
            }
            OcrVerdict::FailClosed(
                OcrBlockReason::EmptyText
                | OcrBlockReason::LowMedianConfidence
                | OcrBlockReason::LowMinimumConfidence
                | OcrBlockReason::TooManyLowConfidenceLines,
            ) => {}
        }
    }
    Ok(OrientOutcome::FailClosed("ocr_unreadable_all_orientations"))
}

pub fn collect_non_text_boxes(
    barcodes: &[DecodedBarcode],
    faces: &[VisualDetection],
    stamps: &[VisualDetection],
) -> Vec<Rect> {
    let mut boxes = Vec::with_capacity(barcodes.len() + faces.len() + stamps.len());
    boxes.extend(barcodes.iter().map(|b| b.bbox));
    boxes.extend(faces.iter().map(|d| d.bbox));
    boxes.extend(stamps.iter().map(|d| d.bbox));
    boxes
}

pub fn blank_boxes(img: &RgbImageBuf, boxes: &[Rect]) -> RgbImageBuf {
    let mut out = img.clone();
    for rect in boxes {
        if let Some(exp) = rect.expand(6, 6, out.width, out.height) {
            out.fill_rect(exp, [255, 255, 255]);
        }
    }
    out
}
