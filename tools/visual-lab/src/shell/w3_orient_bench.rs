//! Wave 3.1 benchmark suite for 0°/90°/180° auto-rotation recovery and `dinov2-small` INT8
//! residual visual anomaly probing.

use super::{
    dinov2_io::Dinov2VisualGuard,
    live_gate::guard_document_lines,
    ocr_orient::{OrientOutcome, blank_boxes, collect_non_text_boxes, scan_page_with_autorotate},
    ort_ocr::OnnxOcrEngine,
    ort_vision::OnnxVisionGuard,
    w3_bench::CoreDocs,
    w3_extras::char_accuracy,
    w3_metrics::{ns_to_ms, read_vm_hwm_mib, summarize_ms, verify_post_mask_leaks},
};
use crate::{
    Result,
    domain::{
        image_buf::RgbImageBuf,
        ocr_post::OcrGateConfig,
        synth_docs::SynthDocument,
        visual_vault::{RedactionRegion, apply_opaque_mask},
    },
};
use serde_json::{Value, json};
use std::{path::Path, time::Instant};

/// Runs orientation-recovery scenarios (`90°` CW, `180°`, and blurred fail-closed) plus optional
/// `dinov2-small` INT8 residual anomaly separation checks (clean blanked vs unmasked graphic).
pub(super) fn run_orient_and_dinov2_suite(
    docs: &CoreDocs,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    mut dinov2: Option<&mut Dinov2VisualGuard>,
    opts: (&Path, &[u8], bool),
) -> Result<Value> {
    let (socket, ttf_sans, run_rf_detr) = opts;
    let rot90 = SynthDocument {
        name: "invoice_rotated_90_cw_autorotate",
        image: docs.invoice.image.rotate_90_cw()?,
        expected_lines: docs.invoice.expected_lines.clone(),
        canaries: docs.invoice.canaries.clone(),
        requisites_block: None,
        requisites_text: None,
    };
    let rot180 = SynthDocument {
        name: "invoice_rotated_180_autorotate",
        image: docs.invoice.image.rotate_180()?,
        expected_lines: docs.invoice.expected_lines.clone(),
        canaries: docs.invoice.canaries.clone(),
        requisites_block: None,
        requisites_text: None,
    };
    let blur_doc = SynthDocument {
        name: "blurred_autorotate_fail_closed",
        image: docs.blurred.image.clone(),
        expected_lines: docs.blurred.expected_lines.clone(),
        canaries: docs.blurred.canaries.clone(),
        requisites_block: None,
        requisites_text: None,
    };

    let mut orient_rows = Vec::new();
    for doc in [&rot90, &rot180, &blur_doc] {
        orient_rows.push(eval_autorotate_doc(
            doc,
            ocr,
            vision,
            dinov2.as_deref_mut(),
            (socket, ttf_sans, run_rf_detr),
        )?);
    }

    let dinov2_probe = match dinov2 {
        Some(guard) => Some(eval_dinov2_probe(docs, ocr, vision, guard, run_rf_detr)?),
        None => None,
    };
    Ok(json!({
        "autorotate_scenarios": orient_rows,
        "dinov2_residual_guard": dinov2_probe,
        "rss_after_vmhwm_mib": read_vm_hwm_mib(),
    }))
}

fn eval_autorotate_doc(
    doc: &SynthDocument,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    dinov2: Option<&mut Dinov2VisualGuard>,
    opts: (&Path, &[u8], bool),
) -> Result<Value> {
    let (socket, ttf_sans, run_rf_detr) = opts;
    let t0 = Instant::now();
    let outcome = scan_page_with_autorotate(
        &doc.image,
        ocr,
        vision,
        dinov2,
        run_rf_detr,
        OcrGateConfig::default(),
    )?;
    match outcome {
        OrientOutcome::FailClosed(reason) => Ok(json!({
            "scenario": doc.name,
            "status": "fail_closed",
            "reason": reason,
            "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
        })),
        OrientOutcome::Readable(scan) => {
            let lines: Vec<String> = scan.ocr_doc.lines.iter().map(|l| l.text.clone()).collect();
            let gate = guard_document_lines(socket, &lines)?;
            let mut regions = Vec::new();
            for (idx, (line, res)) in scan.ocr_doc.lines.iter().zip(&gate.per_line).enumerate() {
                if res.redacted {
                    regions.push(RedactionRegion {
                        bbox: line.bbox,
                        placeholder: format!("@O{}", idx + 1),
                        original_text: line.text.clone(),
                    });
                }
            }
            let mut masked = scan.image.clone();
            if !regions.is_empty() {
                apply_opaque_mask(&mut masked, &regions, ttf_sans)?;
            }
            let leaks = verify_post_mask_leaks(
                doc,
                &masked,
                ocr,
                vision,
                (false, false, true),
                Some(&gate),
            )?;
            let acc = char_accuracy(&doc.expected_lines.join("\n"), &scan.ocr_doc.full_text);
            Ok(json!({
                "scenario": doc.name,
                "status": "readable",
                "recovered_rotation_deg": scan.rotation_deg,
                "char_accuracy": acc,
                "lines": scan.ocr_doc.lines.len(),
                "redacted_lines": gate.redacted_lines,
                "canary_leaks_in_wire": leaks.wire_canaries,
                "canary_leaks_in_masked_ocr": leaks.masked_ocr_canaries,
                "verified_clean": leaks.is_verified(),
                "dinov2": scan.dinov2.map(|(s, ns)| json!({
                    "cls_distance": s.cls_distance,
                    "patch_distance": s.patch_distance,
                    "max_distance": s.max_distance,
                    "anomalous": s.anomalous,
                    "elapsed_ms": ns_to_ms(ns),
                })),
                "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
            }))
        }
    }
}

fn eval_dinov2_probe(
    docs: &CoreDocs,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    guard: &mut Dinov2VisualGuard,
    run_rf_detr: bool,
) -> Result<Value> {
    let mut rows = Vec::new();
    let mut times = Vec::new();

    for doc in [&docs.invoice, &docs.clean_pub, &docs.medical] {
        let (faces, stamps, _, _) = vision.scan_neural(&doc.image, run_rf_detr)?;
        let non_text = collect_non_text_boxes(&[], &faces, &stamps);
        let ocr_in = blank_boxes(&doc.image, &non_text);
        let (verdict, _) = ocr.run_page(&ocr_in, OcrGateConfig::default())?;
        let mut cleared = non_text;
        if let crate::domain::ocr_post::OcrVerdict::Readable(d) = verdict {
            cleared.extend(d.lines.iter().map(|l| l.bbox));
        }
        let (res_gfx, _) = OnnxVisionGuard::scan_residual(&doc.image, &cleared)?;
        cleared.extend(res_gfx.iter().map(|d| d.bbox));
        let residual = blank_boxes(&doc.image, &cleared);
        let (score, ns) = guard.scan_residual_anomaly(&residual)?;
        let ms = ns_to_ms(ns);
        times.push(ms);
        rows.push(json!({
            "probe": format!("blanked_residual:{}", doc.name),
            "expected_anomalous": false,
            "cls_distance": score.cls_distance,
            "patch_distance": score.patch_distance,
            "max_distance": score.max_distance,
            "anomalous": score.anomalous,
            "elapsed_ms": ms,
        }));
    }

    // Unmasked graphic anomaly probes: (1) unmasked medical stamp+signature (only OCR text blanked),
    // (2) unmasked synthetic portrait photo (only OCR text blanked) if fixture provided.
    let (med_verdict, _) = ocr.run_page(&docs.medical.image, OcrGateConfig::default())?;
    let med_text_only = match med_verdict {
        crate::domain::ocr_post::OcrVerdict::Readable(d) => {
            let boxes: Vec<_> = d.lines.iter().map(|l| l.bbox).collect();
            blank_boxes(&docs.medical.image, &boxes)
        }
        _ => docs.medical.image.clone(),
    };
    let (m_score, m_ns) = guard.scan_residual_anomaly(&med_text_only)?;
    times.push(ns_to_ms(m_ns));
    rows.push(json!({
        "probe": "unmasked_anomaly:medical_stamp_and_signature",
        "expected_anomalous": true,
        "cls_distance": m_score.cls_distance,
        "patch_distance": m_score.patch_distance,
        "max_distance": m_score.max_distance,
        "anomalous": m_score.anomalous,
        "elapsed_ms": ns_to_ms(m_ns),
    }));

    if let Some(ref fdoc) = docs.synth_face {
        let mut photo_canvas =
            RgbImageBuf::new(fdoc.image.width, fdoc.image.height, [255, 255, 255])?;
        photo_canvas.blit(0, 0, &fdoc.image);
        let (f_score, f_ns) = guard.scan_residual_anomaly(&photo_canvas)?;
        times.push(ns_to_ms(f_ns));
        rows.push(json!({
            "probe": "unmasked_anomaly:passport_portrait_photo",
            "expected_anomalous": true,
            "cls_distance": f_score.cls_distance,
            "patch_distance": f_score.patch_distance,
            "max_distance": f_score.max_distance,
            "anomalous": f_score.anomalous,
            "elapsed_ms": ns_to_ms(f_ns),
        }));
    }

    Ok(json!({
        "model": "facebook/dinov2-small (INT8, Apache-2.0)",
        "latency": summarize_ms(times),
        "probes": rows,
    }))
}
