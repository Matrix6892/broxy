//! Offline Wave 4 Axis D + Sol 6.2 P0/P1 audit unit tests:
//! - `PP-LCNet_x1_0_doc_ori` preprocess/decode/fallback planning
//! - Pure-Rust ±15° deskew & exact reverse-coordinate transform + clean scan guardrail
//! - Pure-Rust illumination normalization + clean scan guardrail + chromatic stamp dropout
//! - Multi-page 5-page streaming PDF CDR & post-audit (`page_count`, 0 text ops, 0 canaries)
//! - P0: secrets (`sec_*`/`pem_*`/`jwt_*`) never enter reversible `aliases`; monotonic `@V<n>` tags
//! - P1: `read_bounded_frame` hard-rejects `limit + 1` bytes and wraps raw input in `Zeroizing`

use crate::{
    Failure, Result,
    domain::{
        deskew::{deskew_if_needed, estimate_skew_deg, rotate_cw_bilinear},
        doc_ori::{
            DEFAULT_DOC_ORI_CONF_THRESH, decode_doc_ori_output, doc_ori_preprocess_bgr,
            plan_orientation_turns,
        },
        illumination::{
            assess_illumination, normalize_illumination_if_needed,
            suppress_chromatic_stamps_for_ocr,
        },
        image_buf::{Rect, RgbImageBuf},
        ocr_post::OcrLine,
        pdf_audit::PdfThreat,
        synth_docs::{FontPack, build_clean_public_doc, build_invoice_doc},
        synth_mobile::{
            apply_shadow_and_crease, build_mobile_clean_tilted_shadow_offer,
            build_mobile_shadow_crease_medical, build_mobile_tilted_9deg_invoice,
            draw_translucent_blue_stamp,
        },
    },
    shell::{
        live_gate::{GuardedLineOutcome, wire_line_contains_irreversible_secret},
        pdf_cdr::{StreamingPdfCdrBuilder, audit_cdr_pdf_pages, inspect_pdf, stream_pdf_pages},
        visual_daemon::read_bounded_frame,
        visual_pipeline::{VisualAliasCounters, build_line_regions_and_aliases},
        w4_pdf_eval::build_5p_hostile_contract_pdf,
    },
};
use std::io::Cursor;

fn load_fonts() -> Result<FontPack> {
    Ok(FontPack {
        sans: std::fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
            .map_err(|_| Failure::Oracle)?,
        serif: std::fs::read("/usr/share/fonts/truetype/LiberationSerif-Regular.ttf")
            .map_err(|_| Failure::Oracle)?,
        mono_bold: std::fs::read("/usr/share/fonts/truetype/LiberationMono-Bold.ttf")
            .map_err(|_| Failure::Oracle)?,
    })
}

#[test]
fn doc_ori_preprocess_decode_and_confidence_gated_fallback() -> Result<()> {
    let img = RgbImageBuf::new(320, 480, [240, 240, 240])?;
    let tensor = doc_ori_preprocess_bgr(&img)?;
    assert_eq!(tensor.len(), 3 * 224 * 224);
    assert!(tensor.iter().all(|v| v.is_finite()));

    // High confidence 90° CW -> single-pass 270° CW fix (`fix_cw_turns == 3`).
    let pred_90 = decode_doc_ori_output(&[1, 4], &[0.01, 0.96, 0.02, 0.01])?;
    assert_eq!(pred_90.detected_cw_deg, 90);
    assert_eq!(pred_90.fix_cw_turns, 3);
    assert!((pred_90.confidence - 0.96).abs() < 1e-4);
    let (turns_fast, is_fast) = plan_orientation_turns(Some(pred_90), DEFAULT_DOC_ORI_CONF_THRESH);
    assert!(is_fast);
    assert_eq!(turns_fast, vec![3]);

    // Low confidence (< 0.85) -> full 4-angle probe ordered by descending probability.
    let pred_low = decode_doc_ori_output(&[1, 4], &[0.10, 0.25, 0.45, 0.20])?;
    let (turns_fb, is_fast_fb) =
        plan_orientation_turns(Some(pred_low), DEFAULT_DOC_ORI_CONF_THRESH);
    assert!(!is_fast_fb);
    assert_eq!(turns_fb, vec![2, 3, 1, 0]);

    // Non-finite or bad shape fails closed.
    assert!(decode_doc_ori_output(&[1, 3], &[0.3, 0.3, 0.4]).is_err());
    assert!(decode_doc_ori_output(&[1, 4], &[f32::NAN, 0.0, 0.0, 1.0]).is_err());
    Ok(())
}

#[test]
fn deskew_recovers_tilts_preserves_clean_scans_and_inverts_coords() -> Result<()> {
    let fonts = load_fonts()?;
    let clean = build_invoice_doc(&fonts)?;

    // Guardrail: clean digital A4 scan MUST NOT trigger deskew resampling.
    let clean_est = estimate_skew_deg(&clean.image)?;
    assert!(
        !clean_est.needs_deskew && clean_est.detected_cw_deg.abs() < 0.75,
        "clean scan falsely triggered deskew: {clean_est:?}"
    );

    // +9° CW tilted invoice must be recovered within 0.6°.
    let tilted9 = build_mobile_tilted_9deg_invoice(&fonts)?;
    let est9 = estimate_skew_deg(&tilted9.image)?;
    assert!(est9.needs_deskew, "9deg tilt missed: {est9:?}");
    assert!(
        (est9.detected_cw_deg - 9.0).abs() <= 0.6,
        "expected ~9.0 deg, got {}",
        est9.detected_cw_deg
    );
    let (deskewed, _, xform) = deskew_if_needed(&tilted9.image)?;
    let residual_est = estimate_skew_deg(&deskewed)?;
    assert!(
        residual_est.detected_cw_deg.abs() <= 0.6,
        "residual tilt after deskew too large: {residual_est:?}"
    );

    // -12° CW tilted document must be recovered within 0.6°.
    let (tilted_neg12, _) = rotate_cw_bilinear(&clean.image, -12.0, [255, 255, 255], false)?;
    let est_neg12 = estimate_skew_deg(&tilted_neg12)?;
    assert!(est_neg12.needs_deskew);
    assert!(
        (est_neg12.detected_cw_deg + 12.0).abs() <= 0.6,
        "expected ~-12.0 deg, got {}",
        est_neg12.detected_cw_deg
    );

    // Shadowed + creased upright medical photo MUST NOT falsely deskew along the 4.8° paper crease!
    let med_shadow = build_mobile_shadow_crease_medical(&fonts)?;
    let (med_norm, _, med_applied) = normalize_illumination_if_needed(&med_shadow.image)?;
    assert!(med_applied);
    let med_skew = estimate_skew_deg(&med_norm)?;
    assert!(
        !med_skew.needs_deskew && med_skew.detected_cw_deg.abs() < 0.75,
        "paper crease / blue stamp falsely triggered deskew: {med_skew:?}"
    );

    // Forward/inverse point & bounding-box mapping round-trips accurately.
    let (fx, fy) = xform.forward_point(320.0, 480.0);
    let (ix, iy) = xform.inverse_point(fx, fy);
    assert!((ix - 320.0).abs() < 1e-2 && (iy - 480.0).abs() < 1e-2);
    let mapped = xform
        .map_rect_to_original(Rect::new(200, 220, 400, 48)?)
        .ok_or(Failure::Ocr)?;
    assert!(mapped.w >= 380 && mapped.h >= 48);
    Ok(())
}

#[test]
fn illumination_guardrail_shadow_normalization_and_chromatic_stamp_dropout() -> Result<()> {
    let fonts = load_fonts()?;
    let clean = build_clean_public_doc(&fonts)?;

    // Guardrail: clean digital scan MUST bypass normalization byte-exact.
    let clean_stats = assess_illumination(&clean.image)?;
    assert!(
        !clean_stats.needs_normalization,
        "clean scan triggered illumination normalization: {clean_stats:?}"
    );
    let (untouched, _, applied) = normalize_illumination_if_needed(&clean.image)?;
    assert!(!applied && untouched == clean.image);

    // Shadowed + creased medical photo triggers normalization and restores uniform paper.
    let shadowed = build_mobile_shadow_crease_medical(&fonts)?;
    let before = assess_illumination(&shadowed.image)?;
    assert!(before.needs_normalization && before.bg_span >= 60);
    let (norm, _, norm_applied) = normalize_illumination_if_needed(&shadowed.image)?;
    assert!(norm_applied);
    let after = assess_illumination(&norm)?;
    assert!(
        after.bg_p15 >= 235 && after.bg_span <= 20,
        "shadow not flattened: {after:?}"
    );

    // Tilted shadowed clean offer normalizes cleanly too.
    let offer = build_mobile_clean_tilted_shadow_offer(&fonts)?;
    let (offer_norm, _, offer_applied) = normalize_illumination_if_needed(&offer.image)?;
    assert!(offer_applied);
    assert!(assess_illumination(&offer_norm)?.bg_p15 >= 235);

    // Chromatic stamp dropout lifts blue stamp ink while keeping dark black text untouched.
    let mut patch = RgbImageBuf::new(200, 200, [255, 255, 255])?;
    patch.fill_rect(Rect::new(60, 90, 80, 12)?, [15, 15, 15]);
    draw_translucent_blue_stamp(&mut patch, 100, 100, 50);
    let (ocr_copy, suppressed) = suppress_chromatic_stamps_for_ocr(&patch);
    assert!(suppressed > 200);
    // Black text pixel under stamp remains dark (< 40).
    let dark_px = ocr_copy.get_pixel(100, 95).ok_or(Failure::Ocr)?;
    assert!(dark_px[0] < 40 && dark_px[1] < 40 && dark_px[2] < 40);

    // Ensure shadow helper works deterministically on small canvas too.
    let small_sh = apply_shadow_and_crease(&patch, 0.4, true)?;
    assert_eq!((small_sh.width, small_sh.height), (200, 200));
    Ok(())
}

#[test]
fn multipage_5p_streaming_pdf_cdr_and_page_count_audit() -> Result<()> {
    let fonts = load_fonts()?;
    let (hostile_pdf, canaries, _) = build_5p_hostile_contract_pdf(&fonts.sans)?;
    let pre = inspect_pdf(&hostile_pdf)?;
    assert_eq!(pre.page_count, 5);
    assert!(pre.has(PdfThreat::Info));
    assert!(pre.has(PdfThreat::Metadata));
    assert!(pre.has(PdfThreat::Annots));
    assert!(pre.has(PdfThreat::EmbeddedFiles));
    assert!(pre.has(PdfThreat::HiddenTextTr3));
    assert!(pre.text_operator_count >= 15);

    let mut builder = StreamingPdfCdrBuilder::new();
    let streamed = stream_pdf_pages(&hostile_pdf, 1.0, 16, |_idx, page| {
        builder.append_page(&page)
    })?;
    assert_eq!(streamed, 5);
    assert_eq!(builder.page_count(), 5);
    let rebuilt = builder.finish()?;

    // Hidden channel canaries must be 0 in rebuilt image-only 5-page PDF.
    let hidden_only: Vec<&str> = canaries.iter().take(8).map(String::as_str).collect();
    let audit = audit_cdr_pdf_pages(&rebuilt, 5, &hidden_only)?;
    assert!(audit.passed, "5-page CDR audit failed: {audit:?}");
    assert_eq!(audit.structure.page_count, 5);
    assert_eq!(audit.structure.text_operator_count, 0);
    assert_eq!(audit.canary_hits, 0);

    // Expecting wrong page count MUST fail closed with PageCountMismatch.
    let bad_count = audit_cdr_pdf_pages(&rebuilt, 4, &hidden_only)?;
    assert!(!bad_count.passed);
    assert!(bad_count.structure.has(PdfThreat::PageCountMismatch));
    Ok(())
}

#[test]
fn p0_secrets_never_enter_aliases_and_attachments_never_collide() -> Result<()> {
    assert!(wire_line_contains_irreversible_secret(&format!(
        "{}_KEY={}{}",
        "API", "{{ref:", "sec_a1b2c3d4e5f60708}}"
    )));
    assert!(wire_line_contains_irreversible_secret(&format!(
        "val={}{}",
        "{{ref:", "pem_0011223344556677}}"
    )));
    assert!(wire_line_contains_irreversible_secret(&format!(
        "hdr {}{}",
        "{{ref:", "jwt_deadbeefcafebabe}}"
    )));
    assert!(!wire_line_contains_irreversible_secret(
        "ИНН @O1 контакт @P1"
    ));

    let mk_line = |y: u32, text: &str| -> Result<OcrLine> {
        Ok(OcrLine {
            bbox: Rect::new(40, y, 420, 30)?,
            text: text.to_owned(),
            mean_conf: 0.99,
            min_conf: 0.95,
            byte_start: 0,
            byte_end: text.len(),
        })
    };

    let mut counters =
        VisualAliasCounters::with_epoch([0xab, 0xcd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xef]);

    // Attachment 1: one PII line + one secret credential line.
    let att1_lines = vec![
        mk_line(100, "Поставщик: ООО «Тест» ИНН 9901234561")?,
        mk_line(
            160,
            &format!(
                "Authorization: {} {}-live-secret-token-999999",
                "Bearer", "sk"
            ),
        )?,
    ];
    let att1_outcomes = vec![
        GuardedLineOutcome {
            redacted: true,
            entity_tags: vec!["ИНН-ЮЛ".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome {
            redacted: true,
            contains_secret: true,
            ..GuardedLineOutcome::default()
        },
    ];
    let mut aliases1 = Vec::new();
    let (regions1, needles1) = build_line_regions_and_aliases(
        &att1_lines,
        &att1_outcomes,
        2,
        &mut aliases1,
        &mut counters,
    );
    assert_eq!(regions1.len(), 2);
    assert_eq!(needles1.len(), 3); // INN span + 2 full lines
    assert_eq!(aliases1.len(), 1);
    assert_eq!(
        aliases1.first().map(|a| a.placeholder.as_str()),
        Some("[Vabcd0123456789ef_1]")
    );
    assert!(
        aliases1
            .iter()
            .all(|a| !a.original.contains("sk-live-secret"))
    );
    assert_eq!(
        regions1.get(1).map(|r| r.placeholder.as_str()),
        Some("[SECRET_1]")
    );
    assert_second_attachment_non_colliding(&mut counters, &aliases1)?;
    Ok(())
}

fn assert_second_attachment_non_colliding(
    counters: &mut VisualAliasCounters,
    aliases1: &[broxy_proxy::VisualAlias],
) -> Result<()> {
    let att2_lines = vec![OcrLine {
        bbox: Rect::new(40, 100, 420, 30)?,
        text: "Директор: Ахметов Рустам Ильдарович".to_owned(),
        mean_conf: 0.99,
        min_conf: 0.95,
        byte_start: 0,
        byte_end: 65,
    }];
    let att2_outcomes = vec![GuardedLineOutcome {
        redacted: true,
        entity_tags: vec!["ФизЛицо".to_owned()],
        ..GuardedLineOutcome::default()
    }];
    let mut aliases2 = Vec::new();
    let (_regions2, _) = build_line_regions_and_aliases(
        &att2_lines,
        &att2_outcomes,
        1,
        &mut aliases2,
        counters,
    );
    assert_eq!(aliases2.len(), 1);
    let tag2 = aliases2.first().map(|a| a.placeholder.as_str());
    assert_eq!(tag2, Some("[Vabcd0123456789ef_2]"));
    assert_ne!(tag2, Some("[Vabcd0123456789ef_1]"));
    assert_ne!(tag2, Some("@P1"));
    assert_ne!(tag2, Some("@O1"));

    let a1 = aliases1.first().ok_or(Failure::Restore)?;
    let a2 = aliases2.first().ok_or(Failure::Restore)?;
    let restored = broxy_proxy::restore_visual_aliases(
        "Сверка: [Vabcd0123456789ef_1] / [Vabcd0123456789ef_2] / @P1",
        &[
            (a1.placeholder.as_str(), a1.original.as_str()),
            (a2.placeholder.as_str(), a2.original.as_str()),
        ],
    );
    assert!(
        restored.contains("9901234561") && restored.contains("Ахметов") && restored.contains("@P1")
    );
    Ok(())
}

#[test]
fn p1_bounded_frame_reader_rejects_limit_plus_one_in_zeroizing_buf() -> Result<()> {
    let limit = 64_u64;
    let exact = vec![b'A'; 64];
    let ok = read_bounded_frame(Cursor::new(&exact), limit)
        .map_err(|_| Failure::Export)?
        .ok_or(Failure::Export)?;
    assert_eq!(ok.as_slice(), exact.as_slice());

    let oversized = vec![b'B'; 65];
    let rejected =
        read_bounded_frame(Cursor::new(&oversized), limit).map_err(|_| Failure::Export)?;
    assert!(rejected.is_none(), "limit + 1 frame must be hard-rejected");
    Ok(())
}
