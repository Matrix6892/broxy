//! Automatic 0°/90°/180°/270° fast orientation recovery, adaptive illumination normalization,
//! ±15° pure-Rust deskew, and fail-closed visual/barcode/OCR page scanning.

use super::{
    barcode_io::scan_barcodes,
    dinov2_io::Dinov2VisualGuard,
    doc_ori_io::DocOrientationClassifier,
    ort_ocr::{OcrTimings, OnnxOcrEngine},
    ort_vision::OnnxVisionGuard,
};
use crate::{
    Result,
    domain::{
        barcode::{BarcodeVerdict, DecodedBarcode, detect_unreadable_qr_patterns},
        deskew::{DeskewTransform, deskew_if_needed},
        dinov2_guard::Dinov2AnomalyScore,
        doc_ori::plan_orientation_turns,
        illumination::{normalize_illumination_if_needed, suppress_chromatic_stamps_in_place},
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{OcrBlockReason, OcrDocument, OcrGateConfig, OcrVerdict},
        vision_post::VisualDetection,
    },
};
use std::time::Instant;

/// Explicit Axis D preprocessing mode enabling strict BEFORE vs AFTER benchmarking (P3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AxisDMode {
    /// Wave 3.1 baseline: brute-force 4-angle probe, no deskew, no illumination normalization.
    Disabled,
    /// Full Axis D: fast doc-ori classifier + illumination normalization + ±15° deskew + stamp dropout.
    Enabled,
}

/// Configuration bundle for one page scan.
#[derive(Clone, Copy, Debug)]
pub struct PageScanConfig {
    pub run_rf_detr: bool,
    pub gate: OcrGateConfig,
    pub axis_d: AxisDMode,
}

/// Telemetry collected by Axis D preprocessing stages on one page.
#[derive(Clone, Copy, Debug)]
pub struct AxisDPageTelemetry {
    pub orient_cls_ns: u128,
    pub orient_cls_conf: Option<f32>,
    pub orient_fast_path: bool,
    pub orient_attempts: u8,
    pub illum_ns: u128,
    pub illum_applied: bool,
    pub deskew_ns: u128,
    pub skew_deg: f32,
    pub deskew_applied: bool,
    pub chromatic_pixels_suppressed: usize,
    pub deskew_transform: DeskewTransform,
}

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
    pub axis_d: AxisDPageTelemetry,
}

/// Fail-closed outcome of orientation-aware page inspection.
pub enum OrientOutcome {
    Readable(Box<OrientedPageScan>),
    FailClosed(&'static str),
}

/// Backwards-compatible Wave 3.1 entry point (brute-force 0°/90°/180°/270° probe, no Axis D).
pub fn scan_page_with_autorotate(
    img: &RgbImageBuf,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    dinov2: Option<&mut Dinov2VisualGuard>,
    run_rf_detr: bool,
    gate: OcrGateConfig,
) -> Result<OrientOutcome> {
    scan_page_with_axis_d(
        img,
        ocr,
        vision,
        None,
        dinov2,
        PageScanConfig {
            run_rf_detr,
            gate,
            axis_d: AxisDMode::Disabled,
        },
    )
}

/// Inspects a page with optional fast `PP-LCNet_x1_0_doc_ori` single-pass orientation (falling
/// back to 4-angle probe only when classifier confidence `< threshold`), guardrailed illumination
/// normalization, pure-Rust `±15°` deskew, and chromatic stamp suppression on the OCR copy.
pub fn scan_page_with_axis_d(
    img: &RgbImageBuf,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    doc_ori: Option<&mut DocOrientationClassifier>,
    dinov2: Option<&mut Dinov2VisualGuard>,
    cfg: PageScanConfig,
) -> Result<OrientOutcome> {
    if img.laplacian_variance() < cfg.gate.min_sharpness {
        return Ok(OrientOutcome::FailClosed("low_sharpness"));
    }

    let (turns_to_try, orient_cls_ns, orient_cls_conf, orient_fast_path) =
        match (cfg.axis_d, doc_ori) {
            (AxisDMode::Enabled, Some(clf)) => {
                let (pred, ns) = clf.classify(img)?;
                let (turns, fast) = plan_orientation_turns(Some(pred), clf.threshold());
                (turns, ns, Some(pred.confidence), fast)
            }
            _ => (vec![0, 1, 2, 3], 0, None, false),
        };

    let mut dinov2 = dinov2;
    let mut attempts = 0_u8;
    for turns in turns_to_try {
        attempts = attempts.saturating_add(1);
        let rotated = img.rotate_cw(turns)?;
        let (candidate, pre) = preprocess_upright_candidate(&rotated, cfg.axis_d)?;

        let (faces, stamps_sigs_nn, _, _) = vision.scan_neural(&candidate, cfg.run_rf_detr)?;
        let face_boxes: Vec<Rect> = faces.iter().map(|d| d.bbox).collect();
        let barcodes = match scan_barcodes(&candidate, &face_boxes)? {
            BarcodeVerdict::Clear(list) => list,
            BarcodeVerdict::FailClosedCorruptPattern { .. } => {
                return Ok(OrientOutcome::FailClosed("corrupt_barcode"));
            }
        };
        // Pre-illumination corrupt QR guard: brightening dim paper (e.g. luma 90 -> 149) must
        // never hide an undecodable 2D QR finder square present on the original frame.
        if pre.illum_applied
            && has_pre_illumination_corrupt_qr(&rotated, &barcodes, &face_boxes, pre.xform)
        {
            return Ok(OrientOutcome::FailClosed("corrupt_barcode"));
        }

        let non_text = collect_non_text_boxes(&barcodes, &faces, &stamps_sigs_nn);
        let (ocr_input, chroma_suppressed) =
            build_ocr_input(&candidate, &barcodes, &faces, &stamps_sigs_nn, cfg.axis_d);
        let (ocr_verdict, ocr_time) = ocr.run_page(&ocr_input, cfg.gate)?;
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
                let rotation_deg = u16::from(turns % 4) * 90;
                let telemetry = AxisDPageTelemetry {
                    orient_cls_ns,
                    orient_cls_conf,
                    orient_fast_path,
                    orient_attempts: attempts,
                    illum_ns: pre.illum_ns,
                    illum_applied: pre.illum_applied,
                    deskew_ns: pre.deskew_ns,
                    skew_deg: pre.skew_deg,
                    deskew_applied: pre.deskew_applied,
                    chromatic_pixels_suppressed: chroma_suppressed,
                    deskew_transform: pre.xform,
                };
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
                    axis_d: telemetry,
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

struct PreprocOutput {
    illum_ns: u128,
    illum_applied: bool,
    deskew_ns: u128,
    skew_deg: f32,
    deskew_applied: bool,
    xform: DeskewTransform,
}

fn preprocess_upright_candidate(
    rotated: &RgbImageBuf,
    mode: AxisDMode,
) -> Result<(RgbImageBuf, PreprocOutput)> {
    match mode {
        AxisDMode::Disabled => Ok((
            rotated.clone(),
            PreprocOutput {
                illum_ns: 0,
                illum_applied: false,
                deskew_ns: 0,
                skew_deg: 0.0,
                deskew_applied: false,
                xform: DeskewTransform::identity(rotated.width, rotated.height),
            },
        )),
        AxisDMode::Enabled => {
            let t_illum = Instant::now();
            let (after_illum, _stats, illum_applied) = normalize_illumination_if_needed(rotated)?;
            let illum_ns = t_illum.elapsed().as_nanos();

            let t_deskew = Instant::now();
            let (candidate, est, xform) = deskew_if_needed(&after_illum)?;
            let deskew_ns = t_deskew.elapsed().as_nanos();
            Ok((
                candidate,
                PreprocOutput {
                    illum_ns,
                    illum_applied,
                    deskew_ns,
                    skew_deg: est.detected_cw_deg,
                    deskew_applied: est.needs_deskew,
                    xform,
                },
            ))
        }
    }
}

fn build_ocr_input(
    candidate: &RgbImageBuf,
    barcodes: &[DecodedBarcode],
    faces: &[VisualDetection],
    stamps: &[VisualDetection],
    mode: AxisDMode,
) -> (RgbImageBuf, usize) {
    match mode {
        AxisDMode::Enabled => {
            let mut hard_blank = Vec::with_capacity(barcodes.len() + faces.len());
            hard_blank.extend(barcodes.iter().map(|b| b.bbox));
            hard_blank.extend(faces.iter().map(|d| d.bbox));
            let mut ocr_buf = blank_boxes(candidate, &hard_blank);
            let suppressed = suppress_chromatic_stamps_in_place(&mut ocr_buf);
            (ocr_buf, suppressed)
        }
        AxisDMode::Disabled => {
            let non_text = collect_non_text_boxes(barcodes, faces, stamps);
            (blank_boxes(candidate, &non_text), 0)
        }
    }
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

/// Checks the pre-illumination image for unreadable 2D QR finder squares outside any already
/// decoded barcode or detected face mapped back through `xform`.
#[must_use]
pub fn has_pre_illumination_corrupt_qr(
    pre_illum: &RgbImageBuf,
    decoded_on_candidate: &[DecodedBarcode],
    faces_on_candidate: &[Rect],
    xform: DeskewTransform,
) -> bool {
    let mut excluded: Vec<Rect> = Vec::with_capacity(
        decoded_on_candidate
            .len()
            .saturating_add(faces_on_candidate.len()),
    );
    for bc in decoded_on_candidate {
        if let Some(mapped) = xform.map_rect_to_original(bc.bbox) {
            excluded.push(mapped);
        }
    }
    for &face in faces_on_candidate {
        if let Some(mapped) = xform.map_rect_to_original(face) {
            excluded.push(mapped);
        }
    }
    !detect_unreadable_qr_patterns(pre_illum, &[], &excluded).is_empty()
}
