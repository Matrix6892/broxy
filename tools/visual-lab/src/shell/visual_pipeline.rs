//! End-to-end `broxy.visual.v1` raster (PNG/JPEG) and streaming multi-page PDF CDR pipeline.

mod aliases;

pub use aliases::{VisualAliasCounters, build_line_regions_and_aliases};

use super::{
    barcode_io::scan_barcodes,
    dinov2_io::Dinov2VisualGuard,
    doc_ori_io::DocOrientationClassifier,
    live_gate::guard_document_lines,
    ocr_orient::{
        AxisDMode, OrientOutcome, OrientedPageScan, PageScanConfig, scan_page_with_axis_d,
    },
    ort_ocr::OnnxOcrEngine,
    ort_vision::OnnxVisionGuard,
    pdf_cdr::{StreamingPdfCdrBuilder, audit_cdr_pdf_pages, stream_pdf_pages},
    raster_clean::{encode_clean_png, inspect_raster_metadata},
};
use crate::{
    Failure, Result,
    domain::{
        barcode::BarcodeVerdict,
        image_buf::RgbImageBuf,
        ocr_post::{OcrGateConfig, OcrVerdict},
        visual_vault::{RedactionRegion, apply_opaque_mask},
    },
};
use broxy_proxy::{
    MAX_VISUAL_INPUT_BYTES, VisualAlias, VisualMediaKind, VisualRequest, VisualResponse,
    decode_base64_bounded,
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
        sensitive_needles: Vec<String>,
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
    match req.media {
        VisualMediaKind::Png | VisualMediaKind::Jpeg => sanitize_raster_req(id, &raw, state),
        VisualMediaKind::Pdf => sanitize_pdf_req(id, &raw, state),
    }
}

fn sanitize_raster_req(id: String, raw: &[u8], state: &mut VisualDaemonState) -> VisualResponse {
    let Ok(dyn_img) = image::load_from_memory(raw) else {
        return VisualResponse::fail_closed(id, "raster_decode_failed");
    };
    let rgb = dyn_img.to_rgb8();
    let Ok(buf) = RgbImageBuf::from_raw(rgb.width(), rgb.height(), rgb.into_raw()) else {
        return VisualResponse::fail_closed(id, "invalid_raster_dimensions");
    };
    let mut aliases = Vec::new();
    match sanitize_one_page(&buf, state, &mut aliases) {
        Ok(PageOutcome::Sanitized { image, .. }) => {
            let Ok(png) = encode_clean_png(&image) else {
                return VisualResponse::fail_closed(id, "png_encode_failed");
            };
            if !inspect_raster_metadata(&png).is_clean() {
                return VisualResponse::fail_closed(id, "residual_raster_metadata");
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
    let mut builder = StreamingPdfCdrBuilder::new();
    let mut fail_reason: Option<&'static str> = None;

    let stream_res = stream_pdf_pages(
        raw,
        2.0,
        MAX_PDF_PAGES,
        |_idx, page| match sanitize_one_page(&page, state, &mut aliases)? {
            PageOutcome::Sanitized {
                image,
                sensitive_needles,
            } => {
                needles.extend(sensitive_needles);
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
    let Ok(page_count) = stream_res else {
        return VisualResponse::fail_closed(id, "pdf_stream_pipeline_failed");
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
    let (mut regions, needles) = build_line_regions_and_aliases(
        &scan.ocr_doc.lines,
        &gate.per_line,
        ocr_count,
        aliases,
        &mut state.alias_counters,
    );
    append_non_text_regions(scan, &mut regions, &mut state.alias_counters);

    let mut masked = scan.image.clone();
    if !regions.is_empty() {
        apply_opaque_mask(&mut masked, &regions, &state.ttf_sans)?;
    }
    if !verify_masked_page(&masked, scan, &needles, &mut state.ocr, &mut state.vision)? {
        return Ok(PageOutcome::FailClosed("post_mask_verification_failed"));
    }
    Ok(PageOutcome::Sanitized {
        image: masked,
        sensitive_needles: needles,
    })
}

fn append_non_text_regions(
    scan: &OrientedPageScan,
    regions: &mut Vec<RedactionRegion>,
    counters: &mut VisualAliasCounters,
) {
    for bc in &scan.barcodes {
        regions.push(RedactionRegion {
            bbox: bc.bbox,
            placeholder: counters.next_barcode(),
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
}

fn verify_masked_page(
    masked: &RgbImageBuf,
    scan: &OrientedPageScan,
    needles: &[String],
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
) -> Result<bool> {
    if !scan.faces.is_empty() && !vision.detect_faces(masked, 0.55)?.is_empty() {
        return Ok(false);
    }
    if !scan.barcodes.is_empty() {
        match scan_barcodes(masked, &[])? {
            BarcodeVerdict::Clear(list) if !list.is_empty() => return Ok(false),
            BarcodeVerdict::FailClosedCorruptPattern { .. } => return Ok(false),
            BarcodeVerdict::Clear(_) => {}
        }
    }
    if !needles.is_empty() {
        let open_gate = OcrGateConfig {
            min_median_conf: 0.0,
            min_line_conf: 0.0,
            min_char_conf: 0.0,
            max_low_conf_ratio: 1.0,
            min_sharpness: 0.0,
        };
        let (verdict, _) = ocr.run_page(masked, open_gate)?;
        let OcrVerdict::Readable(doc) = verdict else {
            return Ok(false);
        };
        for needle in needles {
            if doc.full_text.contains(needle.as_str()) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
