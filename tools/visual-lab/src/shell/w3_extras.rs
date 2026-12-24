//! Wave 3 specialized scenario runners: OCR accuracy, GOST barcodes, EXIF/XMP, and hostile PDF CDR.

use super::{
    barcode_io::{encode_datamatrix_rgb, encode_qr_rgb},
    live_gate::guard_document_lines,
    ort_ocr::OnnxOcrEngine,
    pdf_cdr::{audit_cdr_pdf, build_image_only_pdf, inspect_pdf, rasterize_pdf},
    pdf_hostile::{HostilePdfSpec, build_hostile_cyrillic_pdf},
    raster_clean::{inject_synthetic_exif_and_xmp_jpeg, sanitize_raster_to_png},
    w3_metrics::{ns_to_ms, save_png_if_requested},
};
use crate::{
    Failure, Result,
    domain::{
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{OcrDocument, OcrGateConfig, OcrVerdict},
        pdf_audit::{PdfPostAudit, PdfThreat, PdfThreatReport, count_subslice},
        synth_docs::{FontPack, SynthDocument, build_payment_barcodes_doc, synth_requisites},
        visual_vault::{RedactionRegion, apply_opaque_mask},
    },
};
use serde_json::{Value, json};
use std::{path::Path, time::Instant};

/// Computes character-level similarity (`1 - normalized Levenshtein`) between expected and OCR text.
#[must_use]
pub fn char_accuracy(expected: &str, actual: &str) -> f32 {
    let a: Vec<char> = expected.chars().filter(|c| !c.is_whitespace()).collect();
    let b: Vec<char> = actual.chars().filter(|c| !c.is_whitespace()).collect();
    if a.is_empty() {
        return if b.is_empty() { 1.0 } else { 0.0 };
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0_usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        if let Some(first) = curr.first_mut() {
            *first = i + 1;
        }
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let del = prev
                .get(j + 1)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let ins = curr.get(j).copied().unwrap_or(usize::MAX).saturating_add(1);
            let sub = prev
                .get(j)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(cost);
            if let Some(slot) = curr.get_mut(j + 1) {
                *slot = del.min(ins).min(sub);
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let dist = prev.get(b.len()).copied().unwrap_or(a.len());
    let denom = a.len().max(b.len());
    let kept = denom.saturating_sub(dist);
    let num_f = crate::domain::num::u32_to_f32(u32::try_from(kept).unwrap_or(0));
    let den_f = crate::domain::num::u32_to_f32(u32::try_from(denom).unwrap_or(1));
    num_f / den_f
}

/// Builds Scenario 2 (GOST ST00011 Win-1251 + ST00012 UTF-8 + DataMatrix) + Scenario 2b (corrupt QR).
pub fn build_barcode_scenarios(fonts: &FontPack) -> Result<(SynthDocument, SynthDocument)> {
    let req = synth_requisites()?;
    let payload_1251 = format!(
        "ST00011|Name={}|PersonalAcc={}|BankName=АО ТестБанк|BIC={}|CorrespAcc={}|PayeeINN={}|KPP={}|Purpose=Оплата по счету 407",
        req.org, req.rs, req.bik, req.ks, req.inn, req.kpp
    );
    let payload_utf8 = format!(
        "ST00012|Name={}|PersonalAcc={}|BankName=АО ТестБанк|BIC={}|CorrespAcc={}|PayeeINN={}|LastName=Петров|FirstName=Иван",
        req.org, req.rs, req.bik, req.ks, req.inn
    );
    let dm_payload = "0104607024720148215testSerial\u{001D}91EE06\u{001D}92testCrypto99";

    let qr1 = encode_qr_rgb(&payload_1251, "windows-1251", 340)?;
    let qr2 = encode_qr_rgb(&payload_utf8, "utf-8", 340)?;
    let dm = encode_datamatrix_rgb(dm_payload, 8, 24)?;
    let good = build_payment_barcodes_doc(fonts, &qr1, &qr2, &dm)?;

    let mut corrupt_qr = qr2;
    let damage = Rect::new(
        corrupt_qr.width / 4,
        corrupt_qr.height / 4,
        corrupt_qr.width / 2,
        corrupt_qr.height / 2,
    )?;
    corrupt_qr.fill_rect(damage, [255, 255, 255]);
    let mut corrupt_img = RgbImageBuf::new(1000, 1400, [255, 255, 255])?;
    corrupt_img.blit(300, 420, &corrupt_qr);
    let corrupt_doc = SynthDocument {
        name: "corrupt_qr_fail_closed",
        image: corrupt_img,
        expected_lines: Vec::new(),
        canaries: Vec::new(),
        requisites_block: None,
        requisites_text: None,
    };
    Ok((good, corrupt_doc))
}

/// Runs Scenario 5: Hostile Cyrillic PDF -> `lopdf` inspect -> `hayro` raster -> OCR + Gate -> fresh image-only PDF -> post-audit.
pub fn eval_hostile_pdf_cdr(
    ttf_sans: &[u8],
    ocr: &mut OnnxOcrEngine,
    socket: &Path,
    out_dir: Option<&Path>,
) -> Result<Value> {
    let t0 = Instant::now();
    if let Some(dir) = out_dir {
        let stale = dir.join("hostile-cdr-clean.pdf");
        if stale.exists() {
            std::fs::remove_file(&stale).map_err(|_| Failure::Export)?;
        }
    }
    let req = synth_requisites()?;
    let visible = vec![
        "Счет 1С № 881-ПДФ от 20.11.2026".to_owned(),
        format!("Поставщик: {} ИНН {} КПП {}", req.org, req.inn, req.kpp),
        format!("БИК {} р/с {}", req.bik, req.rs),
        format!("Главный бухгалтер: {}", req.accountant),
    ];
    let canaries = [
        "CANARY_HIDDEN_TR3_991827",
        "CANARY_INFO_AUTHOR_774411",
        "CANARY_ANNOT_NOTE_552233",
        "CANARY_EMBED_FILE_883399",
        "CANARY_XMP_META_661144",
    ];
    let hostile_pdf = build_hostile_cyrillic_pdf(&HostilePdfSpec {
        ttf_bytes: ttf_sans.to_vec(),
        visible_lines: visible.clone(),
        hidden_tr3_canary: canaries[0].to_owned(),
        info_canary: canaries[1].to_owned(),
        annot_canary: canaries[2].to_owned(),
        embed_canary: canaries[3].to_owned(),
        xmp_canary: canaries[4].to_owned(),
    })?;
    let pre = inspect_pdf(&hostile_pdf)?;

    let t_rast = Instant::now();
    let mut pages = rasterize_pdf(&hostile_pdf, 2.0)?;
    let rast_ms = ns_to_ms(t_rast.elapsed().as_nanos());

    let page = pages.first_mut().ok_or(Failure::Ocr)?;
    let (ocr_verdict, ocr_time) = ocr.run_page(page, OcrGateConfig::default())?;
    let OcrVerdict::Readable(ocr_doc) = ocr_verdict else {
        return Err(Failure::Ocr);
    };
    let gate_lines: Vec<String> = ocr_doc.lines.iter().map(|l| l.text.clone()).collect();
    let gate = guard_document_lines(socket, &gate_lines)?;
    let vis_canaries = [req.inn.as_str(), req.rs.as_str(), req.accountant];
    let masked_regions =
        mask_pdf_page_lines(page, &ocr_doc, &gate.per_line, &vis_canaries, ttf_sans)?;

    let t_rebuild = Instant::now();
    let cdr_pdf = build_image_only_pdf(&pages)?;
    let rebuild_ms = ns_to_ms(t_rebuild.elapsed().as_nanos());

    let all_canaries = [
        canaries[0],
        canaries[1],
        canaries[2],
        canaries[3],
        canaries[4],
        req.inn.as_str(),
        req.rs.as_str(),
        req.accountant,
    ];
    let post = audit_cdr_pdf(&cdr_pdf, &all_canaries)?;
    if let Some(dir) = out_dir {
        std::fs::write(dir.join("hostile-input.pdf"), &hostile_pdf).map_err(|_| Failure::Export)?;
        write_audited_cdr_pdf(dir, &cdr_pdf, &post)?;
        if let Some(first_page) = pages.first() {
            save_png_if_requested(dir, "hostile-cdr-page.png", first_page)?;
        }
    } else if !post.passed {
        return Err(Failure::Export);
    }

    Ok(format_pdf_cdr_json(
        &pre,
        &post,
        &gate,
        PdfCdrStats {
            rast_ms,
            acc: char_accuracy(&visible.join("\n"), &ocr_doc.full_text),
            ocr_lines: ocr_time.line_count,
            ocr_ms: ns_to_ms(ocr_time.total_ns),
            masked_regions,
            rebuild_ms,
            total_ms: ns_to_ms(t0.elapsed().as_nanos()),
        },
    ))
}

struct PdfCdrStats {
    rast_ms: f64,
    acc: f32,
    ocr_lines: usize,
    ocr_ms: f64,
    masked_regions: usize,
    rebuild_ms: f64,
    total_ms: f64,
}

fn mask_pdf_page_lines(
    page: &mut RgbImageBuf,
    ocr_doc: &OcrDocument,
    per_line: &[super::live_gate::GuardedLineOutcome],
    canaries: &[&str],
    ttf_sans: &[u8],
) -> Result<usize> {
    let mut regions = Vec::new();
    for (idx, (line, outcome)) in ocr_doc.lines.iter().zip(per_line.iter()).enumerate() {
        if outcome.redacted || canaries.iter().any(|c| line.text.contains(c)) {
            regions.push(RedactionRegion {
                bbox: line.bbox,
                placeholder: format!("[REDACTED_{}]", idx + 1),
                original_text: line.text.clone(),
            });
        }
    }
    if !regions.is_empty() {
        apply_opaque_mask(page, &regions, ttf_sans)?;
    }
    Ok(regions.len())
}

fn format_pdf_cdr_json(
    pre: &PdfThreatReport,
    post: &PdfPostAudit,
    gate: &super::live_gate::LiveGateOutcome,
    s: PdfCdrStats,
) -> Value {
    json!({
        "scenario": "hostile_pdf_cdr",
        "pre_cdr_threats": threat_json(pre),
        "hayro_raster_ms": s.rast_ms,
        "ocr_char_accuracy": s.acc,
        "ocr_lines": s.ocr_lines,
        "ocr_total_ms": s.ocr_ms,
        "gate1_gate2_tokens": gate.semantic_token_count,
        "gate1_gate2_blocked_lines": gate.blocked_lines,
        "gate1_gate2_redacted_lines": gate.redacted_lines,
        "gate1_gate2_ms": ns_to_ms(gate.elapsed_ns),
        "masked_regions": s.masked_regions,
        "rebuild_pdf_ms": s.rebuild_ms,
        "post_cdr_audit": {
            "passed": post.passed,
            "canary_hits": post.canary_hits,
            "structure": threat_json(&post.structure),
        },
        "total_ms": s.total_ms,
    })
}

/// Writes `hostile-cdr-clean.pdf` ONLY when `post.passed == true`; deletes any stale file and
/// fails closed with `Failure::Export` when post-audit fails.
pub fn write_audited_cdr_pdf(dir: &Path, cdr_pdf: &[u8], post: &PdfPostAudit) -> Result<()> {
    let dst = dir.join("hostile-cdr-clean.pdf");
    if !post.passed {
        if dst.exists() {
            std::fs::remove_file(&dst).map_err(|_| Failure::Export)?;
        }
        return Err(Failure::Export);
    }
    std::fs::write(&dst, cdr_pdf).map_err(|_| Failure::Export)
}

fn threat_json(r: &PdfThreatReport) -> Value {
    json!({
        "has_info": r.has(PdfThreat::Info),
        "has_metadata": r.has(PdfThreat::Metadata),
        "has_annots": r.has(PdfThreat::Annots),
        "has_embedded_files": r.has(PdfThreat::EmbeddedFiles),
        "has_hidden_text_tr3": r.has(PdfThreat::HiddenTextTr3),
        "has_form_xobject": r.has(PdfThreat::FormXObject),
        "has_font_resource": r.has(PdfThreat::FontResource),
        "has_depth_limit_exceeded": r.has(PdfThreat::DepthLimitExceeded),
        "text_operator_count": r.text_operator_count,
        "startxref_count": r.startxref_count,
        "eof_count": r.eof_count,
    })
}

/// Runs Scenario 4e: JPEG with real EXIF Artist + XMP canary -> detect -> re-encode -> verify 0 metadata & 0 canary.
pub fn eval_exif_strip(sample_img: &RgbImageBuf) -> Result<Value> {
    let t0 = Instant::now();
    let canary = "CANARY_EXIF_GPS_AUTHOR_445566";
    let dirty_jpeg = inject_synthetic_exif_and_xmp_jpeg(sample_img, canary)?;
    let (_rgb, clean_png, before, after) = sanitize_raster_to_png(&dirty_jpeg)?;
    Ok(json!({
        "scenario": "exif_xmp_raster_strip",
        "before": {
            "exif_fields": before.exif_field_count,
            "has_xmp": before.has_xmp,
            "jpeg_app_markers": before.jpeg_app_markers,
            "canary_hits": count_subslice(&dirty_jpeg, canary.as_bytes()),
        },
        "after": {
            "clean": after.is_clean(),
            "exif_fields": after.exif_field_count,
            "has_xmp": after.has_xmp,
            "png_text_chunks": after.png_text_chunks,
            "canary_hits": count_subslice(&clean_png, canary.as_bytes()),
        },
        "elapsed_ms": ns_to_ms(t0.elapsed().as_nanos()),
    }))
}
