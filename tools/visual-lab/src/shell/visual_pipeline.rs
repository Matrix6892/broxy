//! End-to-end `broxy.visual.v1` raster (PNG/JPEG) and streaming multi-page PDF CDR pipeline.

mod aliases;
mod pdf_verify;

pub use aliases::{
    ScanRedactionPlan, VisualAliasCounters, build_line_regions_and_aliases,
    build_scan_redaction_plan, build_scan_regions_and_aliases, prune_unrecoverable_aliases,
};
pub use pdf_verify::{
    PageRedactionExpectation, PdfVerifySpec, verify_emitted_pdf_bytes, verify_emitted_png_bytes,
};

use super::{
    dinov2_io::Dinov2VisualGuard,
    doc_ori_io::DocOrientationClassifier,
    live_gate::guard_document_lines,
    ocr_orient::{
        AxisDMode, OrientOutcome, OrientedPageScan, PageScanConfig, scan_page_with_axis_d,
    },
    ort_ocr::OnnxOcrEngine,
    ort_vision::OnnxVisionGuard,
    pdf_cdr::{StreamingPdfCdrBuilder, audit_cdr_pdf_pages, stream_pdf_pages},
    raster_clean::{
        MAX_RASTER_DIM, MAX_RASTER_PIXELS, decode_raster_bounded, encode_clean_png,
        inspect_raster_metadata,
    },
};
use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        ocr_post::OcrGateConfig,
        visual_vault::{MaskRenderReport, apply_opaque_mask},
    },
};
use broxy_proxy::{
    MAX_VISUAL_INPUT_BYTES, VisualAlias, VisualMediaKind, VisualRequest, VisualResponse,
    decode_base64_bounded, probe_gate2_v1_socket, verify_gate2_socket_security,
};
use broxy_vault::Zeroizing;

const MAX_PDF_PAGES: usize = 16;

/// Live models and monotonic alias state owned by the single-threaded `serve-visual` daemon.
pub struct VisualDaemonState {
    pub ocr: OnnxOcrEngine,
    pub vision: OnnxVisionGuard,
    pub doc_ori: Option<DocOrientationClassifier>,
    pub dinov2: Option<Dinov2VisualGuard>,
    pub gate2_socket: std::path::PathBuf,
    pub ttf_sans: Vec<u8>,
    pub run_rf_detr: bool,
    pub axis_d: AxisDMode,
    pub alias_counters: VisualAliasCounters,
}

enum PageOutcome {
    Sanitized {
        image: RgbImageBuf,
        expectation: PageRedactionExpectation,
    },
    FailClosed(&'static str),
}

/// Processes one `broxy.visual.v1` request and returns a verified fail-closed [`VisualResponse`].
pub fn handle_visual_request(req: &VisualRequest, state: &mut VisualDaemonState) -> VisualResponse {
    let id = req.request_id.clone();
    let Some(raw_vec) = decode_base64_bounded(&req.payload_b64, MAX_VISUAL_INPUT_BYTES) else {
        return VisualResponse::fail_closed(id, "invalid_or_oversized_base64");
    };
    let raw = Zeroizing::new(raw_vec);
    if raw.is_empty() || !req.media.validate_magic(&raw) {
        return VisualResponse::fail_closed(id, "invalid_media_magic");
    }
    if verify_gate2_socket_security(&state.gate2_socket).is_err()
        || probe_gate2_v1_socket(&state.gate2_socket, 1_500).is_err()
    {
        return VisualResponse::fail_closed(id, "gate2_unavailable");
    }
    match req.media {
        VisualMediaKind::Png | VisualMediaKind::Jpeg => sanitize_raster_req(id, &raw, state),
        VisualMediaKind::Pdf => sanitize_pdf_req(id, &raw, state),
    }
}

fn sanitize_raster_req(id: String, raw: &[u8], state: &mut VisualDaemonState) -> VisualResponse {
    let buf = match decode_raster_bounded(raw, MAX_RASTER_DIM, MAX_RASTER_PIXELS) {
        Ok(b) => b,
        Err(Failure::CanvasOverflow) => {
            return VisualResponse::fail_closed(id, "raster_dimensions_exceeded");
        }
        Err(_) => return VisualResponse::fail_closed(id, "raster_decode_failed"),
    };
    let mut aliases = Vec::new();
    match sanitize_one_page(&buf, state, &mut aliases) {
        Ok(PageOutcome::Sanitized { image, expectation }) => {
            let Ok(png) = encode_clean_png(&image) else {
                return VisualResponse::fail_closed(id, "png_encode_failed");
            };
            if !inspect_raster_metadata(&png).is_clean() {
                return VisualResponse::fail_closed(id, "residual_raster_metadata");
            }
            let Ok(verified) =
                verify_emitted_png_bytes(&png, &expectation, &mut state.ocr, &mut state.vision)
            else {
                return VisualResponse::fail_closed(id, "post_mask_verification_error");
            };
            if !verified {
                return VisualResponse::fail_closed(id, "post_mask_verification_failed");
            }
            VisualResponse::sanitized(id, VisualMediaKind::Png, &png, aliases)
        }
        Ok(PageOutcome::FailClosed(reason)) => VisualResponse::fail_closed(id, reason),
        Err(_) => VisualResponse::fail_closed(id, "visual_pipeline_error"),
    }
}

fn sanitize_pdf_req(id: String, raw: &[u8], state: &mut VisualDaemonState) -> VisualResponse {
    let mut aliases = Vec::new();
    let mut needles = Vec::new();
    let mut expectations = Vec::new();
    let mut builder = StreamingPdfCdrBuilder::new();
    let mut fail_reason: Option<&'static str> = None;

    let stream_res = stream_pdf_pages(
        raw,
        2.0,
        MAX_PDF_PAGES,
        |_idx, page| match sanitize_one_page(&page, state, &mut aliases)? {
            PageOutcome::Sanitized { image, expectation } => {
                needles.extend(expectation.sensitive_needles.iter().cloned());
                expectations.push(expectation);
                builder.append_page(&image)
            }
            PageOutcome::FailClosed(reason) => {
                fail_reason = Some(reason);
                Err(Failure::Guard)
            }
        },
    );

    if let Some(reason) = fail_reason {
        return VisualResponse::fail_closed(id, reason);
    }
    let page_count = match stream_res {
        Ok(n) => n,
        Err(Failure::CanvasOverflow) => {
            return VisualResponse::fail_closed(id, "pdf_pixel_budget_exceeded");
        }
        Err(_) => return VisualResponse::fail_closed(id, "pdf_stream_pipeline_failed"),
    };
    let Ok(cdr_pdf) = builder.finish() else {
        return VisualResponse::fail_closed(id, "pdf_rebuild_failed");
    };
    let needle_refs: Vec<&str> = needles.iter().map(String::as_str).collect();
    let Ok(audit) = audit_cdr_pdf_pages(&cdr_pdf, page_count, &needle_refs) else {
        return VisualResponse::fail_closed(id, "pdf_audit_error");
    };
    if !audit.passed {
        return VisualResponse::fail_closed(id, "pdf_post_audit_failed");
    }
    let verify_spec = PdfVerifySpec {
        expected_pages: page_count,
        max_pages: MAX_PDF_PAGES,
        render_scale: 2.0,
        pages: expectations,
        extra_canaries: Vec::new(),
    };
    let Ok(emitted_check) =
        verify_emitted_pdf_bytes(&cdr_pdf, &verify_spec, &mut state.ocr, &mut state.vision)
    else {
        return VisualResponse::fail_closed(id, "pdf_post_ocr_verification_error");
    };
    if !emitted_check.all_pages_verified {
        return VisualResponse::fail_closed(id, "pdf_post_ocr_verification_failed");
    }
    VisualResponse::sanitized(id, VisualMediaKind::Pdf, &cdr_pdf, aliases)
}

fn sanitize_one_page(
    img: &RgbImageBuf,
    state: &mut VisualDaemonState,
    aliases: &mut Vec<VisualAlias>,
) -> Result<PageOutcome> {
    let cfg = PageScanConfig {
        run_rf_detr: state.run_rf_detr,
        gate: OcrGateConfig::default(),
        axis_d: state.axis_d,
    };
    let orient = scan_page_with_axis_d(
        img,
        &mut state.ocr,
        &mut state.vision,
        state.doc_ori.as_mut(),
        state.dinov2.as_mut(),
        cfg,
    )?;
    let OrientOutcome::Readable(scan) = orient else {
        let OrientOutcome::FailClosed(reason) = orient else {
            return Ok(PageOutcome::FailClosed("orient_failed"));
        };
        return Ok(PageOutcome::FailClosed(reason));
    };
    if let Some((score, _)) = scan.dinov2
        && score.anomalous
    {
        return Ok(PageOutcome::FailClosed("dinov2_visual_anomaly"));
    }
    mask_and_verify_scan(&scan, state, aliases)
}

fn mask_and_verify_scan(
    scan: &OrientedPageScan,
    state: &mut VisualDaemonState,
    aliases: &mut Vec<VisualAlias>,
) -> Result<PageOutcome> {
    let mut lines: Vec<String> = scan.ocr_doc.lines.iter().map(|l| l.text.clone()).collect();
    let ocr_count = lines.len();
    for bc in &scan.barcodes {
        lines.extend(bc.guard_text.lines().map(str::to_owned));
    }
    let gate = guard_document_lines(&state.gate2_socket, &lines)?;
    let plan = build_scan_redaction_plan(
        scan,
        &gate.per_line,
        ocr_count,
        aliases,
        &mut state.alias_counters,
    );

    let mut masked = scan.image.clone();
    let mask_report = if !plan.regions.is_empty() {
        apply_opaque_mask(&mut masked, &plan.regions, &state.ttf_sans)?
    } else {
        MaskRenderReport::default()
    };
    prune_unrecoverable_aliases(aliases, &mask_report);
    let expectation = PageRedactionExpectation {
        masked_width: masked.width,
        masked_height: masked.height,
        rendered_boxes: mask_report.boxes,
        sensitive_needles: plan.sensitive_needles,
        blocked_context_needles: plan.blocked_context_needles,
        approved_safe_lines: plan.approved_safe_lines,
    };
    Ok(PageOutcome::Sanitized {
        image: masked,
        expectation,
    })
}
