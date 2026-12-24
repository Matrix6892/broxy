//! End-to-end `broxy.visual.v1` raster (PNG/JPEG) and PDF CDR sanitization pipeline.

use super::{
    barcode_io::scan_barcodes,
    dinov2_io::Dinov2VisualGuard,
    live_gate::{GuardedLineOutcome, guard_document_lines},
    ocr_orient::{OrientOutcome, OrientedPageScan, scan_page_with_autorotate},
    ort_ocr::OnnxOcrEngine,
    ort_vision::OnnxVisionGuard,
    pdf_cdr::{audit_cdr_pdf, build_image_only_pdf, rasterize_pdf},
    raster_clean::{encode_clean_png, inspect_raster_metadata},
};
use crate::{
    Result,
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
use broxy_ru_pii::scan_ru_pii;

const MAX_PDF_PAGES: usize = 16;

/// Live models and settings owned by the single-threaded `serve-visual` daemon (P5).
pub struct VisualDaemonState {
    pub ocr: OnnxOcrEngine,
    pub vision: OnnxVisionGuard,
    pub dinov2: Option<Dinov2VisualGuard>,
    pub gate2_socket: std::path::PathBuf,
    pub ttf_sans: Vec<u8>,
    pub run_rf_detr: bool,
}

#[derive(Default)]
struct AliasCounters {
    org: u32,
    person: u32,
    medical: u32,
    barcode: u32,
}

impl AliasCounters {
    fn next_for_line(&mut self, outcome: &GuardedLineOutcome) -> (String, &'static str) {
        let is_med = outcome
            .entity_tags
            .iter()
            .any(|t| t.contains("Пациент") || t.contains("СНИЛС") || t.contains("ОМС"));
        let is_org = outcome.blocked_fail_closed
            || outcome.entity_tags.iter().any(|t| {
                t.contains("ИНН-ЮЛ")
                    || t.contains("КПП")
                    || t.contains("БИК")
                    || t.contains("Р/С")
                    || t.contains("К/С")
                    || t.contains("Счет")
                    || t.contains("ООО")
                    || t.contains("АО")
                    || t.contains("Организ")
                    || t.contains("ИП")
            });
        if is_med {
            self.medical = self.medical.saturating_add(1);
            (format!("@M{}", self.medical), "patient")
        } else if is_org {
            self.org = self.org.saturating_add(1);
            (format!("@O{}", self.org), "org")
        } else {
            self.person = self.person.saturating_add(1);
            (format!("@P{}", self.person), "person")
        }
    }

    fn next_barcode(&mut self) -> String {
        self.barcode = self.barcode.saturating_add(1);
        format!("[BARCODE_{}]", self.barcode)
    }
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
    let Some(raw) = decode_base64_bounded(&req.payload_b64, MAX_VISUAL_INPUT_BYTES) else {
        return VisualResponse::fail_closed(id, "invalid_or_oversized_base64");
    };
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
    let mut counters = AliasCounters::default();
    match sanitize_one_page(&buf, state, &mut aliases, &mut counters) {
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
    let Ok(pages) = rasterize_pdf(raw, 2.0) else {
        return VisualResponse::fail_closed(id, "pdf_rasterize_failed");
    };
    if pages.is_empty() || pages.len() > MAX_PDF_PAGES {
        return VisualResponse::fail_closed(id, "pdf_page_count_out_of_bounds");
    }
    let mut aliases = Vec::new();
    let mut counters = AliasCounters::default();
    let mut clean_pages = Vec::with_capacity(pages.len());
    let mut needles = Vec::new();

    for page in &pages {
        match sanitize_one_page(page, state, &mut aliases, &mut counters) {
            Ok(PageOutcome::Sanitized {
                image,
                sensitive_needles,
            }) => {
                clean_pages.push(image);
                needles.extend(sensitive_needles);
            }
            Ok(PageOutcome::FailClosed(reason)) => return VisualResponse::fail_closed(id, reason),
            Err(_) => return VisualResponse::fail_closed(id, "pdf_page_pipeline_error"),
        }
    }
    let Ok(cdr_pdf) = build_image_only_pdf(&clean_pages) else {
        return VisualResponse::fail_closed(id, "pdf_rebuild_failed");
    };
    let needle_refs: Vec<&str> = needles.iter().map(String::as_str).collect();
    let Ok(audit) = audit_cdr_pdf(&cdr_pdf, &needle_refs) else {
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
    counters: &mut AliasCounters,
) -> Result<PageOutcome> {
    let orient = scan_page_with_autorotate(
        img,
        &mut state.ocr,
        &mut state.vision,
        state.dinov2.as_mut(),
        state.run_rf_detr,
        OcrGateConfig::default(),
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
    mask_and_verify_scan(&scan, state, aliases, counters)
}

fn mask_and_verify_scan(
    scan: &OrientedPageScan,
    state: &mut VisualDaemonState,
    aliases: &mut Vec<VisualAlias>,
    counters: &mut AliasCounters,
) -> Result<PageOutcome> {
    let mut lines: Vec<String> = scan.ocr_doc.lines.iter().map(|l| l.text.clone()).collect();
    let ocr_count = lines.len();
    for bc in &scan.barcodes {
        lines.extend(bc.guard_text.lines().map(str::to_owned));
    }
    let gate = guard_document_lines(&state.gate2_socket, &lines)?;
    let (regions, needles) =
        build_regions_and_aliases(scan, &gate.per_line, ocr_count, aliases, counters);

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

fn build_regions_and_aliases(
    scan: &OrientedPageScan,
    per_line: &[GuardedLineOutcome],
    ocr_count: usize,
    aliases: &mut Vec<VisualAlias>,
    counters: &mut AliasCounters,
) -> (Vec<RedactionRegion>, Vec<String>) {
    let mut regions = Vec::new();
    let mut needles = Vec::new();
    for bc in &scan.barcodes {
        let ph = counters.next_barcode();
        regions.push(RedactionRegion {
            bbox: bc.bbox,
            placeholder: ph,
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
    for (line, outcome) in scan
        .ocr_doc
        .lines
        .iter()
        .zip(per_line.iter().take(ocr_count))
    {
        if !outcome.redacted {
            continue;
        }
        let (placeholder, kind) = counters.next_for_line(outcome);
        collect_sensitive_needles(&line.text, &mut needles);
        aliases.push(VisualAlias {
            placeholder: placeholder.clone(),
            original: line.text.clone(),
            kind: Some(kind.to_owned()),
        });
        regions.push(RedactionRegion {
            bbox: line.bbox,
            placeholder,
            original_text: line.text.clone(),
        });
    }
    (regions, needles)
}

fn collect_sensitive_needles(line: &str, out: &mut Vec<String>) {
    for span in scan_ru_pii(line) {
        if let Some(slice) = line.get(span.start..span.end)
            && slice.len() >= 6
        {
            out.push(slice.to_owned());
        }
    }
    let trimmed = line.trim();
    if trimmed.chars().count() >= 8 {
        out.push(trimmed.to_owned());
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
