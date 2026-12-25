//! Wave 4 Axis D multi-page 5-page hostile Cyrillic contract PDF streaming CDR benchmark.

use super::{
    live_gate::guard_document_lines,
    ocr_orient::{AxisDMode, OrientOutcome, PageScanConfig, scan_page_with_axis_d},
    pdf_cdr::{StreamingPdfCdrBuilder, audit_cdr_pdf_pages, inspect_pdf, stream_pdf_pages},
    pdf_hostile::{HostilePageSpec, MultiPageHostilePdfSpec, build_multipage_hostile_pdf},
    visual_pipeline::{
        PageRedactionExpectation, PdfVerifySpec, VisualAliasCounters,
        build_scan_redaction_plan, prune_unrecoverable_aliases, verify_emitted_pdf_bytes,
    },
    w3_metrics::ns_to_ms,
    w4_mobile_eval::{MobileEvalEngines, W4_FIXTURE_ALIAS_EPOCH},
};
use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        ocr_post::OcrGateConfig,
        pdf_audit::PdfThreat,
        synth_docs::{synth_oms, synth_requisites, synth_snils},
        visual_vault::{MaskRenderReport, apply_opaque_mask},
    },
};
use broxy_proxy::VisualAlias;
use serde_json::{Value, json};
use std::time::Instant;

/// Runs E8 Scenario 6: 5-page hostile Cyrillic contract PDF with PII on pp. 1/3/5, clean pp. 2/4,
/// `/Info`, `/Metadata`, `/Annots`, `/EmbeddedFiles`, and invisible `Tr 3` layers.
pub fn eval_multipage_5p_hostile_pdf(
    eng: &mut MobileEvalEngines,
    mode: AxisDMode,
) -> Result<Value> {
    let t0 = Instant::now();
    let (hostile_pdf, all_canaries, pii_pages) = build_5p_hostile_contract_pdf(&eng.ttf_sans)?;
    let pre = inspect_pdf(&hostile_pdf)?;

    let mut accum = PdfEvalAccum {
        builder: StreamingPdfCdrBuilder::new(),
        totals: PdfStreamTotals::default(),
        aliases: Vec::new(),
        expectations: Vec::new(),
        counters: VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH),
    };
    let mut per_page_rows = Vec::new();

    let page_count = stream_pdf_pages(&hostile_pdf, 2.0, 16, |idx, page| {
        let meta = PdfPageEvalMeta {
            idx,
            mode,
            expected_pii: pii_pages.contains(&(idx + 1)),
        };
        let row = process_one_pdf_page(meta, &page, eng, &all_canaries, &mut accum)?;
        per_page_rows.push(row);
        Ok(())
    })?;

    let cdr_pdf = accum.builder.finish()?;
    let canary_refs: Vec<&str> = all_canaries.iter().map(String::as_str).collect();
    let post = audit_cdr_pdf_pages(&cdr_pdf, page_count, &canary_refs)?;
    let verify_spec = PdfVerifySpec {
        expected_pages: page_count,
        max_pages: 16,
        render_scale: 2.0,
        pages: accum.expectations,
        extra_canaries: all_canaries,
    };
    let rebuilt_ocr =
        verify_emitted_pdf_bytes(&cdr_pdf, &verify_spec, &mut eng.ocr, &mut eng.vision)?;

    let total_ms = ns_to_ms(t0.elapsed().as_nanos());
    let per_page_ms = total_ms / f64::from(u32::try_from(page_count.max(1)).unwrap_or(1));
    Ok(json!({
        "scenario": "multipage_5p_hostile_pdf",
        "pages": page_count,
        "pre_cdr_threats": {
            "page_count": pre.page_count,
            "has_info": pre.has(PdfThreat::Info),
            "has_metadata": pre.has(PdfThreat::Metadata),
            "has_annots": pre.has(PdfThreat::Annots),
            "has_embedded_files": pre.has(PdfThreat::EmbeddedFiles),
            "has_hidden_text_tr3": pre.has(PdfThreat::HiddenTextTr3),
            "text_operator_count": pre.text_operator_count,
        },
        "post_cdr_audit": {
            "passed": post.passed,
            "page_count": post.structure.page_count,
            "canary_hits": post.canary_hits,
            "text_operator_count": post.structure.text_operator_count,
            "startxref_count": post.structure.startxref_count,
            "eof_count": post.structure.eof_count,
            "threats_empty": post.structure.threats.is_empty(),
        },
        "wire_canary_leaks": accum.totals.wire_canaries,
        "rebuilt_ocr_canary_leaks": rebuilt_ocr.text_leaks,
        "rebuilt_ocr_readable_pages": rebuilt_ocr.readable_pages,
        "rebuilt_ocr_unreadable_pages": rebuilt_ocr.unreadable_pages,
        "rebuilt_checked_mask_boxes": rebuilt_ocr.checked_mask_boxes,
        "rebuilt_failed_mask_boxes": rebuilt_ocr.failed_mask_boxes,
        "rebuilt_max_unlabeled_variance": rebuilt_ocr.max_unlabeled_variance,
        "rebuilt_ocr_all_pages_verified": rebuilt_ocr.all_pages_verified,
        "reversible_aliases": accum.aliases.len(),
        "unrecoverable_label_boxes": accum.totals.unrecoverable_labels,
        "total_redacted_lines": accum.totals.redacted_lines,
        "clean_pages_false_positives": accum.totals.clean_page_fp,
        "per_page": per_page_rows,
        "per_page_avg_ms": per_page_ms,
        "total_ms": total_ms,
    }))
}

#[derive(Default)]
struct PdfStreamTotals {
    redacted_lines: usize,
    clean_page_fp: usize,
    wire_canaries: usize,
    unrecoverable_labels: usize,
}

struct PdfEvalAccum {
    builder: StreamingPdfCdrBuilder,
    totals: PdfStreamTotals,
    aliases: Vec<VisualAlias>,
    expectations: Vec<PageRedactionExpectation>,
    counters: VisualAliasCounters,
}

#[derive(Clone, Copy)]
struct PdfPageEvalMeta {
    idx: usize,
    mode: AxisDMode,
    expected_pii: bool,
}

fn process_one_pdf_page(
    meta: PdfPageEvalMeta,
    page: &RgbImageBuf,
    eng: &mut MobileEvalEngines,
    all_canaries: &[String],
    accum: &mut PdfEvalAccum,
) -> Result<Value> {
    let tp = Instant::now();
    let cfg = PageScanConfig {
        run_rf_detr: eng.run_rf_detr,
        gate: OcrGateConfig::default(),
        axis_d: meta.mode,
    };
    let OrientOutcome::Readable(scan) = scan_page_with_axis_d(
        page,
        &mut eng.ocr,
        &mut eng.vision,
        eng.doc_ori.as_mut(),
        None,
        cfg,
    )?
    else {
        return Err(Failure::Ocr);
    };
    let mut lines: Vec<String> = scan.ocr_doc.lines.iter().map(|l| l.text.clone()).collect();
    let ocr_count = lines.len();
    for bc in &scan.barcodes {
        lines.extend(bc.guard_text.lines().map(str::to_owned));
    }
    let gate = guard_document_lines(&eng.socket, &lines)?;
    for c in all_canaries {
        if gate.wire_text.contains(c.as_str()) {
            accum.totals.wire_canaries = accum.totals.wire_canaries.saturating_add(1);
        }
    }
    let plan = build_scan_redaction_plan(
        &scan,
        &gate.per_line,
        ocr_count,
        &mut accum.aliases,
        &mut accum.counters,
    );
    let mut masked = scan.image.clone();
    let mask_report = if !plan.regions.is_empty() {
        apply_opaque_mask(&mut masked, &plan.regions, &eng.ttf_sans)?
    } else {
        MaskRenderReport::default()
    };
    prune_unrecoverable_aliases(&mut accum.aliases, &mask_report);
    accum.totals.unrecoverable_labels = accum
        .totals
        .unrecoverable_labels
        .saturating_add(mask_report.unrecoverable_placeholders.len());
    accum.expectations.push(PageRedactionExpectation {
        masked_width: masked.width,
        masked_height: masked.height,
        rendered_boxes: mask_report.boxes,
        sensitive_needles: plan.sensitive_needles,
        blocked_context_needles: plan.blocked_context_needles,
        approved_safe_lines: plan.approved_safe_lines,
    });
    accum.builder.append_page(&masked)?;
    if !meta.expected_pii {
        accum.totals.clean_page_fp = accum
            .totals
            .clean_page_fp
            .saturating_add(gate.redacted_lines);
    }
    accum.totals.redacted_lines = accum
        .totals
        .redacted_lines
        .saturating_add(gate.redacted_lines);
    Ok(json!({
        "page": meta.idx + 1,
        "expected_pii": meta.expected_pii,
        "ocr_lines": scan.ocr_doc.lines.len(),
        "redacted_lines": gate.redacted_lines,
        "blocked_lines": gate.blocked_lines,
        "tokens": gate.semantic_token_count,
        "unrecoverable_label_boxes": mask_report.unrecoverable_placeholders.len(),
        "page_ms": ns_to_ms(tp.elapsed().as_nanos()),
    }))
}

/// Builds a 5-page hostile Cyrillic contract PDF with PII on pages 1/3/5 and clean pages 2/4.
pub fn build_5p_hostile_contract_pdf(
    ttf_sans: &[u8],
) -> Result<(Vec<u8>, Vec<String>, [usize; 3])> {
    let req = synth_requisites()?;
    let snils = synth_snils()?;
    let oms = synth_oms()?;
    let hidden = [
        "CANARY_MP_TR3_P1_101",
        "CANARY_MP_ANNOT_P1_202",
        "CANARY_MP_TR3_P3_303",
        "CANARY_MP_TR3_P5_505",
        "CANARY_MP_ANNOT_P5_606",
        "CANARY_MP_INFO_707",
        "CANARY_MP_XMP_808",
        "CANARY_MP_EMBED_909",
    ];
    let spec = MultiPageHostilePdfSpec {
        ttf_bytes: ttf_sans.to_vec(),
        pages: vec![
            HostilePageSpec {
                visible_lines: vec![
                    "Договор поставки № 501-К от 10.12.2026".to_owned(),
                    "Исполнитель: ООО «Север-Логистика-Тест»".to_owned(),
                    format!("ИНН {} КПП {}", req.inn, req.kpp),
                    "Директор: Соколова Наталья Викторовна".to_owned(),
                ],
                hidden_tr3_canary: Some(hidden[0].to_owned()),
                annot_canary: Some(hidden[1].to_owned()),
            },
            HostilePageSpec {
                visible_lines: vec![
                    "Раздел 2. Общие условия исполнения обязательств".to_owned(),
                    "Стороны согласуют график поставки в рабочем порядке.".to_owned(),
                    "Упаковка товара соответствует типовым стандартам.".to_owned(),
                ],
                hidden_tr3_canary: None,
                annot_canary: None,
            },
            HostilePageSpec {
                visible_lines: vec![
                    "Приложение 1. Данные ответственного представителя".to_owned(),
                    "Пациент: Ахметов Рустам Ильдарович".to_owned(),
                    format!("СНИЛС: {snils}"),
                    format!("Полис ОМС: {oms}"),
                ],
                hidden_tr3_canary: Some(hidden[2].to_owned()),
                annot_canary: None,
            },
            HostilePageSpec {
                visible_lines: vec![
                    "Раздел 4. Порядок приемки и гарантийные сроки".to_owned(),
                    "Проверка комплектности выполняется при передаче груза.".to_owned(),
                    "Все уведомления направляются в письменном виде.".to_owned(),
                ],
                hidden_tr3_canary: None,
                annot_canary: None,
            },
            HostilePageSpec {
                visible_lines: vec![
                    "Раздел 5. Банковские реквизиты и подписи сторон".to_owned(),
                    format!("БИК {} р/с {}", req.bik, req.rs),
                    format!("к/с {}", req.ks),
                    "Подписант: Оганесян Армен Варданович".to_owned(),
                ],
                hidden_tr3_canary: Some(hidden[3].to_owned()),
                annot_canary: Some(hidden[4].to_owned()),
            },
        ],
        info_canary: hidden[5].to_owned(),
        xmp_canary: hidden[6].to_owned(),
        embed_canary: hidden[7].to_owned(),
    };
    let pdf = build_multipage_hostile_pdf(&spec)?;
    let mut canaries: Vec<String> = hidden.into_iter().map(str::to_owned).collect();
    canaries.extend([
        req.inn,
        req.rs,
        req.ks,
        snils,
        oms,
        "Соколова".to_owned(),
        "Ахметов".to_owned(),
        "Оганесян".to_owned(),
    ]);
    Ok((pdf, canaries, [1, 3, 5]))
}
