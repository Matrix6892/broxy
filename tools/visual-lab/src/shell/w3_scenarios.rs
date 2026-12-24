//! Wave 3 pinned model registry and staged A+B+C+E document evaluation pipeline.

use super::{
    barcode_io::scan_barcodes,
    live_gate::{LiveGateOutcome, guard_document_lines, reversible_visual_roundtrip},
    ort_ocr::OnnxOcrEngine,
    ort_vision::{OnnxVisionGuard, VisionGuardOutput},
    w3_extras::char_accuracy,
    w3_metrics::{
        PostMaskLeaks, build_scenario_json, ns_to_ms, remove_stale_masked_artifact,
        save_png_if_requested, verify_post_mask_leaks, write_masked_artifact,
    },
};
use crate::{
    Result,
    domain::{
        barcode::{BarcodeVerdict, DecodedBarcode},
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{OcrDocument, OcrGateConfig, OcrVerdict, map_span_to_rects},
        synth_docs::SynthDocument,
        visual_vault::{RedactionRegion, apply_opaque_mask},
    },
};
use serde_json::{Value, json};
use std::{path::Path, time::Instant};

/// Runs one document through Parts C (pre-OCR neural) -> B (barcodes) -> A (OCR) -> C (residual)
/// -> E (live Gate 1+2 UDS + opaque/reversible mask + post-mask leak verification).
pub fn eval_standard_doc(
    doc: &SynthDocument,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    socket: &Path,
    ttf_sans: &[u8],
    run_rf_detr: bool,
    out_dir: Option<&Path>,
) -> Result<Value> {
    let t0 = Instant::now();
    if let Some(dir) = out_dir {
        remove_stale_masked_artifact(dir, doc.name)?;
    }
    let (faces, stamps_sigs_nn, yunet_ns, rf_detr_ns) =
        vision.scan_neural(&doc.image, run_rf_detr)?;
    let face_boxes: Vec<Rect> = faces.iter().map(|d| d.bbox).collect();

    let t_bc = Instant::now();
    let (bc_status, barcodes) = match scan_barcodes(&doc.image, &face_boxes)? {
        BarcodeVerdict::Clear(list) => ("clear".to_owned(), list),
        BarcodeVerdict::FailClosedCorruptPattern { suspected_boxes } => (
            format!("fail_closed_corrupt_pattern:{}", suspected_boxes.len()),
            Vec::new(),
        ),
    };
    let bc_ns = t_bc.elapsed().as_nanos();

    let non_text = collect_non_text_boxes(&barcodes, &faces, &stamps_sigs_nn);
    let ocr_input = blank_boxes(&doc.image, &non_text);
    let (ocr_verdict, ocr_time) = ocr.run_page(&ocr_input, OcrGateConfig::default())?;
    let (ocr_status, ocr_doc) = match ocr_verdict {
        OcrVerdict::Readable(d) => ("readable".to_owned(), Some(d)),
        OcrVerdict::FailClosed(r) => (format!("fail_closed:{r:?}"), None),
    };

    let mut cleared = non_text;
    if let Some(ref d) = ocr_doc {
        cleared.extend(d.lines.iter().map(|l| l.bbox));
    }
    let (residual_graphics, residual_ns) = OnnxVisionGuard::scan_residual(&doc.image, &cleared)?;
    let vis = VisionGuardOutput {
        faces,
        stamps_sigs_nn,
        residual_graphics,
        yunet_ns,
        rf_detr_ns,
        residual_ns,
    };

    let (gate, ocr_line_count) =
        run_gate_if_ready(socket, ocr_doc.as_ref(), &barcodes, &bc_status)?;
    let page_allowed = ocr_doc.is_some() && bc_status == "clear" && gate.is_some();
    let (masked, reversible_json, leaks, verified_clean) = if page_allowed {
        let (img, rev_json) = apply_document_mask(
            doc,
            ocr_doc.as_ref(),
            gate.as_ref(),
            ocr_line_count,
            &barcodes,
            &vis,
            ttf_sans,
        )?;
        let lk = verify_post_mask_leaks(
            doc,
            &img,
            ocr,
            vision,
            (!vis.faces.is_empty(), !barcodes.is_empty(), true),
            gate.as_ref(),
        )?;
        let clean = lk.is_verified();
        (Some(img), rev_json, lk, clean)
    } else {
        (None, Value::Null, PostMaskLeaks::zero(), false)
    };
    if let Some(dir) = out_dir {
        save_png_if_requested(dir, &format!("{}-raw.png", doc.name), &doc.image)?;
        write_masked_artifact(dir, doc.name, verified_clean, masked.as_ref())?;
    }
    let acc = ocr_doc.as_ref().map_or(0.0, |d| {
        char_accuracy(&doc.expected_lines.join("\n"), &d.full_text)
    });
    Ok(build_scenario_json(
        doc.name,
        (&ocr_status, ocr_doc.as_ref(), ocr_time, acc),
        (&bc_status, &barcodes, bc_ns),
        (&vis, gate.as_ref()),
        (reversible_json, leaks, t0.elapsed().as_nanos()),
    ))
}

fn collect_non_text_boxes(
    barcodes: &[DecodedBarcode],
    faces: &[crate::domain::vision_post::VisualDetection],
    stamps: &[crate::domain::vision_post::VisualDetection],
) -> Vec<Rect> {
    let mut boxes = Vec::with_capacity(barcodes.len() + faces.len() + stamps.len());
    boxes.extend(barcodes.iter().map(|b| b.bbox));
    boxes.extend(faces.iter().map(|d| d.bbox));
    boxes.extend(stamps.iter().map(|d| d.bbox));
    boxes
}

fn blank_boxes(img: &RgbImageBuf, boxes: &[Rect]) -> RgbImageBuf {
    let mut out = img.clone();
    for rect in boxes {
        if let Some(exp) = rect.expand(6, 6, out.width, out.height) {
            out.fill_rect(exp, [255, 255, 255]);
        }
    }
    out
}

fn run_gate_if_ready(
    socket: &Path,
    ocr_doc: Option<&OcrDocument>,
    barcodes: &[DecodedBarcode],
    bc_status: &str,
) -> Result<(Option<LiveGateOutcome>, usize)> {
    let mut lines = Vec::new();
    let mut ocr_line_count = 0_usize;
    if let Some(d) = ocr_doc {
        lines.extend(d.lines.iter().map(|l| l.text.clone()));
        ocr_line_count = lines.len();
    }
    for b in barcodes {
        lines.extend(b.guard_text.lines().map(str::to_owned));
    }
    let gate = if ocr_doc.is_some() && bc_status == "clear" {
        Some(guard_document_lines(socket, &lines)?)
    } else {
        None
    };
    Ok((gate, ocr_line_count))
}

fn apply_document_mask(
    doc: &SynthDocument,
    ocr_doc: Option<&OcrDocument>,
    gate: Option<&LiveGateOutcome>,
    ocr_line_count: usize,
    barcodes: &[DecodedBarcode],
    vis: &VisionGuardOutput,
    ttf_sans: &[u8],
) -> Result<(RgbImageBuf, Value)> {
    if let (Some(req_box), Some(req_txt)) = (doc.requisites_block, doc.requisites_text.as_ref()) {
        let mut rev_regions = vec![RedactionRegion {
            bbox: req_box,
            placeholder: "$реквизиты_компании_1 (@O1)".to_owned(),
            original_text: req_txt.clone(),
        }];
        if let (Some(d), Some(g)) = (ocr_doc, gate) {
            let mut extra_idx = 0_usize;
            for (line, outcome) in d.lines.iter().zip(g.per_line.iter().take(ocr_line_count)) {
                if outcome.redacted && !line.bbox.is_contained_in(req_box) {
                    extra_idx = extra_idx.saturating_add(1);
                    rev_regions.push(RedactionRegion {
                        bbox: line.bbox,
                        placeholder: format!("@P{extra_idx}"),
                        original_text: line.text.clone(),
                    });
                }
            }
        }
        let sim_reply = rev_regions
            .iter()
            .map(|r| r.placeholder.as_str())
            .collect::<Vec<_>>()
            .join(" / ");
        let exp_reply = rev_regions
            .iter()
            .map(|r| r.original_text.as_str())
            .collect::<Vec<_>>()
            .join(" / ");
        let rev = reversible_visual_roundtrip(
            &doc.image,
            &rev_regions,
            ttf_sans,
            &format!("Счёт проверен: {sim_reply}"),
            &format!("Счёт проверен: {exp_reply}"),
        )?;
        let json = json!({
            "byte_exact_image": rev.byte_exact_image,
            "exact_reply": rev.exact_reply,
            "mlocked_entries": rev.mlocked_entries,
            "vault_burned_clean": rev.vault_burned_clean,
            "elapsed_ms": ns_to_ms(rev.elapsed_ns),
        });
        return Ok((rev.masked_image, json));
    }

    let regions = build_mask_regions(doc, ocr_doc, gate, ocr_line_count, barcodes, vis);
    let mut masked = doc.image.clone();
    if !regions.is_empty() {
        apply_opaque_mask(&mut masked, &regions, ttf_sans)?;
    }
    Ok((masked, Value::Null))
}

fn build_mask_regions(
    doc: &SynthDocument,
    ocr_doc: Option<&OcrDocument>,
    gate: Option<&LiveGateOutcome>,
    ocr_line_count: usize,
    barcodes: &[DecodedBarcode],
    vis: &VisionGuardOutput,
) -> Vec<RedactionRegion> {
    let mut regions = Vec::new();
    for (idx, b) in barcodes.iter().enumerate() {
        regions.push(RedactionRegion {
            bbox: b.bbox,
            placeholder: format!("[BARCODE_{}]", idx + 1),
            original_text: b.decoded_text.clone(),
        });
    }
    for (idx, v) in vis.all_boxes().iter().enumerate() {
        regions.push(RedactionRegion {
            bbox: v.bbox,
            placeholder: format!("[{:?}_{}]", v.kind, idx + 1),
            original_text: String::new(),
        });
    }
    if let (Some(d), Some(g)) = (ocr_doc, gate) {
        for (idx, (line, outcome)) in d
            .lines
            .iter()
            .zip(g.per_line.iter().take(ocr_line_count))
            .enumerate()
        {
            if outcome.redacted {
                let tag = if outcome.blocked_fail_closed {
                    format!("[BLOCKED_G2_{}]", idx + 1)
                } else {
                    outcome.entity_tags.first().map_or_else(
                        || format!("@R{}", idx + 1),
                        |t| format!("[{t}_{}]", idx + 1),
                    )
                };
                regions.push(RedactionRegion {
                    bbox: line.bbox,
                    placeholder: tag,
                    original_text: line.text.clone(),
                });
            }
        }
        let mut span_idx = 0_usize;
        for canary in &doc.canaries {
            if let Some(pos) = d.full_text.find(canary.as_str()) {
                for rect in map_span_to_rects(d, pos, pos + canary.len()) {
                    if !regions.iter().any(|r| rect.is_contained_in(r.bbox)) {
                        span_idx = span_idx.saturating_add(1);
                        regions.push(RedactionRegion {
                            bbox: rect,
                            placeholder: format!("@SPAN_{span_idx}"),
                            original_text: canary.clone(),
                        });
                    }
                }
            }
        }
    }
    regions
}
