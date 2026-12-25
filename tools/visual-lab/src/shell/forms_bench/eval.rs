//! Per-form evaluation helpers for Phase 2B blank and synthetic-filled Russian PDF forms.

use super::{
    FormManifestEntry, FormsEngines,
    overlay::{build_synthetic_filled_form_pdf, build_synthetic_overlay_spec},
};
use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        ocr_profile::OcrProfile,
        visual_vault::{MaskRenderReport, apply_opaque_mask},
    },
    shell::{
        live_gate::guard_document_lines,
        ocr_orient::{
            AxisDMode, OrientOutcome, OrientedPageScan, PageScanConfig, scan_page_with_axis_d,
        },
        pdf_cdr::{StreamingPdfCdrBuilder, audit_cdr_pdf_pages, stream_pdf_pages},
        visual_pipeline::{
            PageRedactionExpectation, PdfVerifySpec, VisualAliasCounters,
            build_scan_redaction_plan, prune_unrecoverable_aliases, verify_emitted_pdf_bytes,
        },
        w3_metrics::ns_to_ms,
        w4_mobile_eval::W4_FIXTURE_ALIAS_EPOCH,
    },
};
use serde_json::{Value, json};
use std::time::Instant;

struct MaskedFormResult {
    gate_redacted_lines: usize,
    gate_blocked_lines: usize,
    fp_lines: Vec<String>,
    reversible_aliases: usize,
    unrecoverable_labels: usize,
    cdr_audit_passed: bool,
    cdr_text_ops: usize,
    cdr_stream_canary_hits: usize,
    verify: crate::domain::pdf_audit::EmittedPdfVerifyReport,
}

fn mask_package_and_verify_form(
    scan: &OrientedPageScan,
    page_count: usize,
    extra_canaries: &[String],
    eng: &mut FormsEngines,
) -> Result<MaskedFormResult> {
    let mut lines: Vec<String> = scan.ocr_doc.lines.iter().map(|l| l.text.clone()).collect();
    let ocr_count = lines.len();
    for bc in &scan.barcodes {
        lines.extend(bc.guard_text.lines().map(str::to_owned));
    }
    let gate = guard_document_lines(&eng.socket, &lines)?;
    let fp_lines: Vec<String> = scan
        .ocr_doc
        .lines
        .iter()
        .zip(gate.per_line.iter())
        .filter(|(_, o)| o.redacted)
        .map(|(l, _)| l.text.clone())
        .collect();
    let mut aliases = Vec::new();
    let mut counters = VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH);
    let plan = build_scan_redaction_plan(
        scan,
        &gate.per_line,
        ocr_count,
        &mut aliases,
        &mut counters,
    );
    let mut masked = scan.image.clone();
    let mask_report = if !plan.regions.is_empty() {
        apply_opaque_mask(&mut masked, &plan.regions, &eng.ttf_mask)?
    } else {
        MaskRenderReport::default()
    };
    prune_unrecoverable_aliases(&mut aliases, &mask_report);

    let mut builder = StreamingPdfCdrBuilder::new();
    builder.append_page(&masked)?;
    let cdr_pdf = builder.finish()?;
    let canary_refs: Vec<&str> = extra_canaries.iter().map(String::as_str).collect();
    let audit = audit_cdr_pdf_pages(&cdr_pdf, page_count, &canary_refs)?;
    let verify = verify_emitted_pdf_bytes(
        &cdr_pdf,
        &PdfVerifySpec {
            expected_pages: page_count,
            max_pages: 16,
            render_scale: 2.0,
            pages: vec![PageRedactionExpectation {
                masked_width: masked.width,
                masked_height: masked.height,
                rendered_boxes: mask_report.boxes,
                sensitive_needles: plan.sensitive_needles,
                blocked_context_needles: plan.blocked_context_needles,
                approved_safe_lines: plan.approved_safe_lines,
            }],
            extra_canaries: extra_canaries.to_vec(),
        },
        &mut eng.ocr,
        &mut eng.vision,
    )?;
    Ok(MaskedFormResult {
        gate_redacted_lines: gate.redacted_lines,
        gate_blocked_lines: gate.blocked_lines,
        fp_lines,
        reversible_aliases: aliases.len(),
        unrecoverable_labels: mask_report.unrecoverable_placeholders.len(),
        cdr_audit_passed: audit.passed,
        cdr_text_ops: audit.structure.text_operator_count,
        cdr_stream_canary_hits: audit.canary_hits,
        verify,
    })
}

pub fn eval_blank_form(
    profile: OcrProfile,
    entry: &FormManifestEntry,
    raw_pdf: &[u8],
    eng: &mut FormsEngines,
) -> Result<(Value, RgbImageBuf)> {
    let t0 = Instant::now();
    let mut rendered: Option<RgbImageBuf> = None;
    let page_count = stream_pdf_pages(raw_pdf, 2.0, 16, |_idx, img| {
        rendered = Some(img);
        Ok(())
    })?;
    let page = rendered.ok_or(Failure::Ocr)?;
    let pixels = u64::from(page.width) * u64::from(page.height);
    let row = match scan_input(&page, eng, profile)? {
        OrientOutcome::Readable(scan) => {
            let res = mask_package_and_verify_form(&scan, page_count, &[], eng)?;
            json!({
                "file": entry.file,
                "doc_id": entry.doc_id,
                "page": entry.page,
                "split": entry.split,
                "sha256": entry.sha256,
                "dims": [page.width, page.height],
                "pixels": pixels,
                "status": "readable",
                "ocr_profile": profile.name(),
                "ocr_lines": scan.ocr_doc.lines.len(),
                "median_conf": scan.ocr_doc.median_conf,
                "min_line_conf": scan.ocr_doc.min_line_conf,
                "min_char_conf": scan.ocr_doc.min_char_conf,
                "barcodes": scan.barcodes.len(),
                "residual_graphics": scan.residual_graphics.len(),
                "gate_redacted_lines": res.gate_redacted_lines,
                "gate_blocked_lines": res.gate_blocked_lines,
                "fp_line_samples": res.fp_lines,
                "cdr_audit_passed": res.cdr_audit_passed,
                "emitted_pdf_text_leaks": res.verify.text_leaks,
                "emitted_pdf_unreadable_pages": res.verify.unreadable_pages,
                "emitted_pdf_all_verified": res.cdr_audit_passed && res.verify.all_pages_verified,
                "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
            })
        }
        OrientOutcome::FailClosed(reason) => {
            json!({
                "file": entry.file,
                "doc_id": entry.doc_id,
                "page": entry.page,
                "split": entry.split,
                "sha256": entry.sha256,
                "dims": [page.width, page.height],
                "pixels": pixels,
                "status": "fail_closed",
                "ocr_profile": profile.name(),
                "reason": reason,
                "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
            })
        }
    };
    Ok((row, page))
}

pub fn eval_filled_form(
    profile: OcrProfile,
    idx: usize,
    entry: &FormManifestEntry,
    blank_page: &RgbImageBuf,
    eng: &mut FormsEngines,
) -> Result<Value> {
    let t0 = Instant::now();
    let overlay = build_synthetic_overlay_spec(idx)?;
    let (filled_pdf, all_canaries) = build_synthetic_filled_form_pdf(
        blank_page,
        entry.width_pt,
        entry.height_pt,
        &overlay,
        &eng.ttf_sans,
    )?;
    let mut page_img: Option<RgbImageBuf> = None;
    let page_count = stream_pdf_pages(&filled_pdf, 2.0, 16, |_idx, img| {
        page_img = Some(img);
        Ok(())
    })?;
    let page = page_img.ok_or(Failure::Ocr)?;

    let scan = match scan_input(&page, eng, profile)? {
        OrientOutcome::Readable(scan) => scan,
        OrientOutcome::FailClosed(reason) => {
            return Ok(json!({
                "file": entry.file, "doc_id": entry.doc_id, "page": entry.page,
                "sha256": entry.sha256, "ocr_profile": profile.name(),
                "status": "fail_closed", "reason": reason,
                "pre_mask_visible_canaries_total": overlay.visible_canaries.len(),
                "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
            }));
        }
    };
    let pre_mask_detected = overlay
        .visible_canaries
        .iter()
        .filter(|c| crate::domain::pdf_audit::text_contains_sensitive_needle(&scan.ocr_doc, c, &[]))
        .count();
    let pre_mask_all_detected =
        !overlay.visible_canaries.is_empty() && pre_mask_detected == overlay.visible_canaries.len();
    let res = mask_package_and_verify_form(&scan, page_count, &all_canaries, eng)?;
    let emitted_pdf_all_verified =
        pre_mask_all_detected && res.cdr_audit_passed && res.verify.all_pages_verified;
    Ok(json!({
        "file": entry.file,
        "doc_id": entry.doc_id,
        "page": entry.page,
        "sha256": entry.sha256,
        "ocr_profile": profile.name(),
        "status": "readable",
        "short_gate2_span": overlay.short_span,
        "pre_mask_visible_canaries_detected": pre_mask_detected,
        "pre_mask_visible_canaries_total": overlay.visible_canaries.len(),
        "pre_mask_all_visible_detected": pre_mask_all_detected,
        "ocr_lines": scan.ocr_doc.lines.len(),
        "gate_redacted_lines": res.gate_redacted_lines,
        "gate_blocked_lines": res.gate_blocked_lines,
        "reversible_aliases": res.reversible_aliases,
        "unrecoverable_label_boxes": res.unrecoverable_labels,
        "cdr_audit_passed": res.cdr_audit_passed,
        "cdr_text_ops": res.cdr_text_ops,
        "cdr_stream_canary_hits": res.cdr_stream_canary_hits,
        "emitted_pdf_readable_pages": res.verify.readable_pages,
        "emitted_pdf_unreadable_pages": res.verify.unreadable_pages,
        "emitted_pdf_missing_expectations": res.verify.missing_expectations,
        "emitted_pdf_text_leaks": res.verify.text_leaks,
        "emitted_pdf_checked_mask_boxes": res.verify.checked_mask_boxes,
        "emitted_pdf_failed_mask_boxes": res.verify.failed_mask_boxes,
        "emitted_pdf_faces_after": res.verify.faces_after,
        "emitted_pdf_barcodes_after": res.verify.barcodes_after,
        "emitted_pdf_max_unlabeled_var": res.verify.max_unlabeled_variance,
        "emitted_pdf_all_verified": emitted_pdf_all_verified,
        "total_ms": ns_to_ms(t0.elapsed().as_nanos()),
    }))
}

fn scan_input(
    page: &RgbImageBuf,
    eng: &mut FormsEngines,
    profile: OcrProfile,
) -> Result<OrientOutcome> {
    // Start dense pages upright. A weak line must not authorize a fast rotated guess.
    let classifier = match profile {
        OcrProfile::Strict => eng.doc_ori.as_mut(),
        OcrProfile::DenseForm => None,
    };
    scan_page_with_axis_d(
        page,
        &mut eng.ocr,
        &mut eng.vision,
        classifier,
        None,
        PageScanConfig {
            run_rf_detr: eng.run_rf_detr,
            gate: profile.gate(),
            axis_d: AxisDMode::Enabled,
        },
    )
}
