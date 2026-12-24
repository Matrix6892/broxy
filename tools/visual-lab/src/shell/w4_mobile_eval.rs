//! Wave 4 Axis D raster evaluation helper for `E8-mobile-photo` BEFORE vs AFTER benchmarking.

use super::{
    doc_ori_io::DocOrientationClassifier,
    live_gate::guard_document_lines,
    ocr_orient::{
        AxisDMode, OrientOutcome, OrientedPageScan, PageScanConfig, scan_page_with_axis_d,
    },
    ort_ocr::OnnxOcrEngine,
    ort_vision::OnnxVisionGuard,
    w3_extras::char_accuracy,
    w3_metrics::{ns_to_ms, verify_post_mask_leaks},
};
use crate::{
    Result,
    domain::{
        ocr_post::OcrGateConfig,
        synth_docs::SynthDocument,
        visual_vault::{RedactionRegion, apply_opaque_mask},
    },
};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Instant};

/// Owned engine bundle used across E8 mobile-photo and multi-page PDF benchmarks (P5).
pub struct MobileEvalEngines {
    pub ocr: OnnxOcrEngine,
    pub vision: OnnxVisionGuard,
    pub doc_ori: Option<DocOrientationClassifier>,
    pub socket: PathBuf,
    pub ttf_sans: Vec<u8>,
    pub run_rf_detr: bool,
}

/// Evaluates one E8 mobile-photo raster scenario under `mode` (`Disabled` = BEFORE, `Enabled` = AFTER).
pub fn eval_mobile_raster_doc(
    doc: &SynthDocument,
    eng: &mut MobileEvalEngines,
    mode: AxisDMode,
) -> Result<Value> {
    let t0 = Instant::now();
    let cfg = PageScanConfig {
        run_rf_detr: eng.run_rf_detr,
        gate: OcrGateConfig::default(),
        axis_d: mode,
    };
    let outcome = scan_page_with_axis_d(
        &doc.image,
        &mut eng.ocr,
        &mut eng.vision,
        eng.doc_ori.as_mut(),
        None,
        cfg,
    )?;
    let scan_ms = ns_to_ms(t0.elapsed().as_nanos());

    match outcome {
        OrientOutcome::FailClosed(reason) => Ok(json!({
            "scenario": doc.name,
            "status": "fail_closed",
            "reason": reason,
            "scan_ms": scan_ms,
            "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
        })),
        OrientOutcome::Readable(scan) => finish_readable_raster(doc, &scan, eng, scan_ms, t0),
    }
}

fn finish_readable_raster(
    doc: &SynthDocument,
    scan: &OrientedPageScan,
    eng: &mut MobileEvalEngines,
    scan_ms: f64,
    t0: Instant,
) -> Result<Value> {
    let mut lines: Vec<String> = scan.ocr_doc.lines.iter().map(|l| l.text.clone()).collect();
    let ocr_count = lines.len();
    for bc in &scan.barcodes {
        lines.extend(bc.guard_text.lines().map(str::to_owned));
    }
    let gate = guard_document_lines(&eng.socket, &lines)?;
    let regions = build_eval_regions(scan, &gate.per_line, ocr_count);

    let mut masked = scan.image.clone();
    if !regions.is_empty() {
        apply_opaque_mask(&mut masked, &regions, &eng.ttf_sans)?;
    }
    let leaks = verify_post_mask_leaks(
        doc,
        &masked,
        &mut eng.ocr,
        &mut eng.vision,
        (!scan.faces.is_empty(), !scan.barcodes.is_empty(), true),
        Some(&gate),
    )?;
    let acc = char_accuracy(&doc.expected_lines.join("\n"), &scan.ocr_doc.full_text);
    let fp_count = if doc.canaries.is_empty() {
        gate.redacted_lines + scan.residual_graphics.len() + scan.stamps_sigs_nn.len()
    } else {
        0
    };
    Ok(json!({
        "scenario": doc.name,
        "status": "readable",
        "recovered_rotation_deg": scan.rotation_deg,
        "char_accuracy": acc,
        "ocr_lines": scan.ocr_doc.lines.len(),
        "barcodes_before": scan.barcodes.len(),
        "barcodes_after": leaks.barcodes_after,
        "stamps_nn": scan.stamps_sigs_nn.len(),
        "residual_hits": scan.residual_graphics.len(),
        "gate_redacted_lines": gate.redacted_lines,
        "gate_blocked_lines": gate.blocked_lines,
        "gate_tokens": gate.semantic_token_count,
        "false_positives": fp_count,
        "canary_leaks_in_wire": leaks.wire_canaries,
        "canary_leaks_in_masked_ocr": leaks.masked_ocr_canaries,
        "verified_clean": leaks.is_verified(),
        "axis_d": format_axis_d_json(&scan.axis_d),
        "scan_ms": scan_ms,
        "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
    }))
}

fn build_eval_regions(
    scan: &OrientedPageScan,
    per_line: &[super::live_gate::GuardedLineOutcome],
    ocr_count: usize,
) -> Vec<RedactionRegion> {
    let mut regions = Vec::new();
    for (idx, bc) in scan.barcodes.iter().enumerate() {
        regions.push(RedactionRegion {
            bbox: bc.bbox,
            placeholder: format!("[BARCODE_{}]", idx + 1),
            original_text: bc.decoded_text.clone(),
        });
    }
    for (idx, v) in scan
        .faces
        .iter()
        .chain(&scan.stamps_sigs_nn)
        .chain(&scan.residual_graphics)
        .enumerate()
    {
        regions.push(RedactionRegion {
            bbox: v.bbox,
            placeholder: format!("[{:?}_{}]", v.kind, idx + 1),
            original_text: String::new(),
        });
    }
    for (idx, (line, res)) in scan
        .ocr_doc
        .lines
        .iter()
        .zip(per_line.iter().take(ocr_count))
        .enumerate()
    {
        if res.redacted {
            regions.push(RedactionRegion {
                bbox: line.bbox,
                placeholder: format!("@V{}", idx + 1),
                original_text: line.text.clone(),
            });
        }
    }
    regions
}

fn format_axis_d_json(a: &super::ocr_orient::AxisDPageTelemetry) -> Value {
    json!({
        "orient_cls_ms": ns_to_ms(a.orient_cls_ns),
        "orient_cls_conf": a.orient_cls_conf,
        "orient_fast_path": a.orient_fast_path,
        "orient_attempts": a.orient_attempts,
        "illum_ms": ns_to_ms(a.illum_ns),
        "illum_applied": a.illum_applied,
        "deskew_ms": ns_to_ms(a.deskew_ns),
        "skew_deg": a.skew_deg,
        "deskew_applied": a.deskew_applied,
        "chroma_suppressed_px": a.chromatic_pixels_suppressed,
    })
}
