//! Deterministic unit tests for Track U3:
//! - Short Gate-2-only redacted span extraction (`>= 3` alnum chars) & boundary-safe matching
//! - Post-packaging emitted-PDF mask-box pixel variance / solid-fill audit (pass + tamper fail)
//! - Fail-closed unreadable-page accounting in `tally_emitted_pdf_verification`
//! - Pixel-width check for `<= 6 px` / narrow vs wide `[V<16hex>_n]` placeholders + alias pruning

use crate::{
    Failure, Result,
    domain::{
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{
            OcrBlockReason, OcrGateConfig, OcrLine, OcrVerdict, assemble_and_assess,
        },
        pdf_audit::{
            EmittedPageVerifyInput, MaskPixelAudit, extract_replaced_spans,
            tally_emitted_pdf_verification, text_contains_sensitive_needle,
            verify_mask_boxes_pixels,
        },
        visual_vault::{
            BoxLabelStatus, RedactionRegion, TextStyle, apply_opaque_mask, draw_text_clipped,
        },
    },
    shell::{
        live_gate::GuardedLineOutcome,
        pdf_cdr::{StreamingPdfCdrBuilder, rasterize_pdf},
        visual_pipeline::{
            VisualAliasCounters, build_line_regions_and_aliases, prune_unrecoverable_aliases,
        },
    },
};
use ab_glyph::FontRef;

fn load_sans() -> Result<Vec<u8>> {
    std::fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
        .map_err(|_| Failure::Oracle)
}

#[test]
fn u3_short_gate2_spans_extracted_and_matched_without_word_interior_fp() -> Result<()> {
    // 1. Short Gate-2-only spans (`>= 3` alnum chars) extracted accurately from wire diff.
    let s1 = extract_replaced_spans("Директор: Ким", "Директор: Ким", "Директор: @P1", false);
    assert_eq!(s1, vec!["Ким"]);

    let s2 = extract_replaced_spans("Ким", "Ким", "@P1", false);
    assert_eq!(s2, vec!["Ким"]);

    let s3 = extract_replaced_spans(
        "Имя: Анна, Код: 4510",
        "Имя: Анна, Код: 4510",
        "Имя: @P1, Код: @I1",
        false,
    );
    assert_eq!(s3, vec!["Анна", "4510"]);

    // Cross-line query clips away prepended previous line so only current-line span is emitted.
    let s4 = extract_replaced_spans(
        "к/с 30101810600000000999",
        "БИК 044525999; к/с 30101810600000000999",
        "БИК @O1; к/с @O2",
        false,
    );
    assert_eq!(s4, vec!["30101810600000000999"]);

    // Blocked short line retains its trimmed >=3 alnum text.
    let s5 = extract_replaced_spans("Яна", "Яна", "BLOCKED_GATE2_FAIL_CLOSED", true);
    assert_eq!(s5, vec!["Яна"]);

    // Secret handle extracts exact secret token.
    let secret = format!("{}-live-987654321", "sk");
    let raw_sec = format!("KEY={secret}");
    let wire_sec = format!("KEY={}{}", "{{ref:", "sec_001122334455|len=17|sk..21}}");
    let s6 = extract_replaced_spans(&raw_sec, &raw_sec, &wire_sec, false);
    assert_eq!(s6, vec![secret]);

    // 2. Boundary-safe matching: "Анна" must NOT false-match clean "Указанная сумма",
    //    MUST match standalone "Имя: Анна" AND glued "ИПАнна" inside a redacted box.
    let clean_doc = match assemble_and_assess(
        vec![(
            Rect::new(20, 20, 400, 32)?,
            "Указанная сумма налога к уплате".to_owned(),
            0.99,
            0.95,
        )],
        120.0,
        OcrGateConfig::default(),
    ) {
        OcrVerdict::Readable(d) => d,
        OcrVerdict::FailClosed(_) => return Err(Failure::Ocr),
    };
    assert!(!text_contains_sensitive_needle(&clean_doc, "Анна", &[]));

    let leaked_doc = match assemble_and_assess(
        vec![(
            Rect::new(20, 20, 300, 32)?,
            "Имя:Анна".to_owned(),
            0.99,
            0.95,
        )],
        120.0,
        OcrGateConfig::default(),
    ) {
        OcrVerdict::Readable(d) => d,
        OcrVerdict::FailClosed(_) => return Err(Failure::Ocr),
    };
    assert!(text_contains_sensitive_needle(&leaked_doc, "Анна", &[]));

    let glued_box = Rect::new(20, 20, 200, 32)?;
    let glued_doc = match assemble_and_assess(
        vec![(glued_box, "ИПАнна".to_owned(), 0.99, 0.95)],
        120.0,
        OcrGateConfig::default(),
    ) {
        OcrVerdict::Readable(d) => d,
        OcrVerdict::FailClosed(_) => return Err(Failure::Ocr),
    };
    assert!(text_contains_sensitive_needle(
        &glued_doc,
        "Анна",
        &[glued_box]
    ));
    Ok(())
}

#[test]
fn u3_short_span_enters_needles_via_line_builder() -> Result<()> {
    let lines = vec![OcrLine {
        bbox: Rect::new(30, 40, 260, 34)?,
        text: "Контакт: Ким".to_owned(),
        mean_conf: 0.99,
        min_conf: 0.96,
        byte_start: 0,
        byte_end: 22,
    }];
    let outcomes = vec![GuardedLineOutcome {
        redacted: true,
        entity_tags: vec!["ФизЛицо".to_owned()],
        redacted_spans: vec!["Ким".to_owned()],
        ..GuardedLineOutcome::default()
    }];
    let mut aliases = Vec::new();
    let mut counters =
        VisualAliasCounters::with_epoch([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let (_regions, needles) =
        build_line_regions_and_aliases(&lines, &outcomes, 1, &mut aliases, &mut counters);
    assert!(needles.iter().any(|n| n == "Ким"));
    assert_eq!(aliases.len(), 1);
    Ok(())
}

#[test]
fn u3_emitted_pdf_mask_pixels_verify_solid_fill_and_reject_unmasked_tamper() -> Result<()> {
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let mut page = RgbImageBuf::new(1000, 1400, [255, 255, 255])?;
    let wide_box = Rect::new(80, 120, 420, 38)?;
    let narrow_6px = Rect::new(80, 220, 6, 28)?;
    let narrow_40px = Rect::new(140, 220, 40, 28)?;
    let clip = Rect::new(0, 0, 1000, 1400)?;
    draw_text_clipped(
        &mut page,
        &font,
        84,
        126,
        "Иванов Иван Иванович СНИЛС 901-234-567 12",
        TextStyle {
            px_size: 26.0,
            clip,
            color: [15, 15, 15],
        },
    );
    let unmasked_copy = page.clone();

    let regions = vec![
        RedactionRegion {
            bbox: wide_box,
            placeholder: "[V0123456789abcdef_1]".to_owned(),
            original_text: "Иванов Иван".to_owned(),
        },
        RedactionRegion {
            bbox: narrow_6px,
            placeholder: "[V0123456789abcdef_2]".to_owned(),
            original_text: "Ким".to_owned(),
        },
        RedactionRegion {
            bbox: narrow_40px,
            placeholder: "[V0123456789abcdef_3]".to_owned(),
            original_text: "Яна".to_owned(),
        },
    ];
    let report = apply_opaque_mask(&mut page, &regions, &ttf)?;
    assert_eq!(report.boxes.len(), 3);
    assert_eq!(report.unrecoverable_placeholders.len(), 2);

    // Build actual emitted PDF via StreamingPdfCdrBuilder and re-rasterize with hayro!
    let mut builder = StreamingPdfCdrBuilder::new();
    builder.append_page(&page)?;
    let cdr_pdf = builder.finish()?;
    let rendered = rasterize_pdf(&cdr_pdf, 2.0)?;
    let rpage = rendered.first().ok_or(Failure::Ocr)?;

    let ok_audit = verify_mask_boxes_pixels(rpage, page.width, page.height, &report.boxes);
    assert_eq!(ok_audit.checked_boxes, 3);
    assert_eq!(ok_audit.failed_boxes, 0);
    assert!(ok_audit.max_unlabeled_variance < 120.0);

    // Unmasked page packaged as PDF MUST fail pixel-integrity verification!
    let mut bad_builder = StreamingPdfCdrBuilder::new();
    bad_builder.append_page(&unmasked_copy)?;
    let bad_pdf = bad_builder.finish()?;
    let bad_rendered = rasterize_pdf(&bad_pdf, 2.0)?;
    let bad_rpage = bad_rendered.first().ok_or(Failure::Ocr)?;
    let bad_audit = verify_mask_boxes_pixels(bad_rpage, page.width, page.height, &report.boxes);
    assert_eq!(bad_audit.failed_boxes, 3);
    Ok(())
}

#[test]
fn u3_tally_emitted_pdf_verification_fails_closed_on_unreadable_short_leak_or_bad_pixels()
-> Result<()> {
    let clean = assemble_and_assess(
        vec![(
            Rect::new(20, 20, 300, 32)?,
            "Чистый текст документа".to_owned(),
            0.99,
            0.95,
        )],
        120.0,
        OcrGateConfig::default(),
    );
    let short_leak = assemble_and_assess(
        vec![(
            Rect::new(20, 20, 300, 32)?,
            "Менеджер: Ким".to_owned(),
            0.99,
            0.95,
        )],
        120.0,
        OcrGateConfig::default(),
    );
    let unreadable = OcrVerdict::FailClosed(OcrBlockReason::EmptyText);
    let ok_pix = MaskPixelAudit {
        checked_boxes: 2,
        failed_boxes: 0,
        max_unlabeled_variance: 4.5,
        min_dark_fraction: 0.88,
    };
    let bad_pix = MaskPixelAudit {
        checked_boxes: 2,
        failed_boxes: 1,
        max_unlabeled_variance: 1200.0,
        min_dark_fraction: 0.10,
    };
    let mk = |expectation_present: bool, verdict: OcrVerdict, pixel_audit: MaskPixelAudit| {
        EmittedPageVerifyInput {
            expectation_present,
            verdict,
            needles: vec!["Ким".to_owned()],
            blocked_context_needles: Vec::new(),
            mapped_redacted_boxes: Vec::new(),
            mapped_safe_lines: Vec::new(),
            pixel_audit,
            faces_after: 0,
            barcodes_after: 0,
        }
    };

    // Unreadable page -> text_leaks == None, all_pages_verified == false (never silent 0!).
    let r_unr = tally_emitted_pdf_verification(
        &[mk(true, clean.clone(), ok_pix), mk(true, unreadable, ok_pix)],
        2,
    );
    assert_eq!(r_unr.readable_pages, 1);
    assert_eq!(r_unr.unreadable_pages, 1);
    assert_eq!(r_unr.text_leaks, None);
    assert!(!r_unr.all_pages_verified);

    // Missing page expectation -> missing_expectations == 1, text_leaks == None, fail closed!
    let r_miss = tally_emitted_pdf_verification(
        &[
            mk(true, clean.clone(), ok_pix),
            mk(false, clean.clone(), ok_pix),
        ],
        2,
    );
    assert_eq!(r_miss.readable_pages, 2);
    assert_eq!(r_miss.unreadable_pages, 0);
    assert_eq!(r_miss.missing_expectations, 1);
    assert_eq!(r_miss.text_leaks, None);
    assert!(!r_miss.all_pages_verified);

    // Short Gate-2 span leak -> text_leaks == Some(1), all_pages_verified == false.
    let r_leak = tally_emitted_pdf_verification(&[mk(true, short_leak, ok_pix)], 1);
    assert_eq!(r_leak.text_leaks, Some(1));
    assert!(!r_leak.all_pages_verified);

    // Bad mask pixel variance -> all_pages_verified == false even with 0 OCR leaks.
    let r_pix = tally_emitted_pdf_verification(&[mk(true, clean.clone(), bad_pix)], 1);
    assert_eq!(r_pix.text_leaks, Some(0));
    assert_eq!(r_pix.failed_mask_boxes, 1);
    assert!(!r_pix.all_pages_verified);

    // Remaining face or barcode -> all_pages_verified == false even with 0 text leaks.
    let mut face_page = mk(true, clean.clone(), ok_pix);
    face_page.faces_after = 1;
    let r_face = tally_emitted_pdf_verification(&[face_page], 1);
    assert_eq!(r_face.faces_after, 1);
    assert!(!r_face.all_pages_verified);

    // Clean verified page -> all_pages_verified == true.
    let r_ok = tally_emitted_pdf_verification(&[mk(true, clean, ok_pix)], 1);
    assert_eq!(r_ok.text_leaks, Some(0));
    assert_eq!(r_ok.unreadable_pages, 0);
    assert_eq!(r_ok.missing_expectations, 0);
    assert!(r_ok.all_pages_verified);
    Ok(())
}

#[test]
fn u3_narrow_le_6px_boxes_stay_opaque_and_prune_unrecoverable_aliases() -> Result<()> {
    let ttf = load_sans()?;
    let mut img = RgbImageBuf::new(500, 180, [255, 255, 255])?;
    let wide = Rect::new(20, 20, 340, 38)?;
    let tiny_4 = Rect::new(20, 80, 4, 24)?;
    let tiny_6 = Rect::new(50, 80, 6, 24)?;
    let narrow_60 = Rect::new(90, 80, 60, 26)?;

    let mut aliases = vec![
        broxy_proxy::VisualAlias {
            placeholder: "[Vdeadbeef01234567_1]".to_owned(),
            original: "ИНН 9901234561".to_owned(),
            kind: Some("org".to_owned()),
        },
        broxy_proxy::VisualAlias {
            placeholder: "[Vdeadbeef01234567_2]".to_owned(),
            original: "Ким".to_owned(),
            kind: Some("person".to_owned()),
        },
        broxy_proxy::VisualAlias {
            placeholder: "[Vdeadbeef01234567_3]".to_owned(),
            original: "Яна".to_owned(),
            kind: Some("person".to_owned()),
        },
        broxy_proxy::VisualAlias {
            placeholder: "[Vdeadbeef01234567_4]".to_owned(),
            original: "Олег".to_owned(),
            kind: Some("person".to_owned()),
        },
    ];
    let regions = vec![
        RedactionRegion {
            bbox: wide,
            placeholder: "[Vdeadbeef01234567_1]".to_owned(),
            original_text: "ИНН 9901234561".to_owned(),
        },
        RedactionRegion {
            bbox: tiny_4,
            placeholder: "[Vdeadbeef01234567_2]".to_owned(),
            original_text: "Ким".to_owned(),
        },
        RedactionRegion {
            bbox: tiny_6,
            placeholder: "[Vdeadbeef01234567_3]".to_owned(),
            original_text: "Яна".to_owned(),
        },
        RedactionRegion {
            bbox: narrow_60,
            placeholder: "[Vdeadbeef01234567_4]".to_owned(),
            original_text: "Олег".to_owned(),
        },
    ];
    let report = apply_opaque_mask(&mut img, &regions, &ttf)?;
    prune_unrecoverable_aliases(&mut aliases, &report);

    assert_eq!(aliases.len(), 1);
    assert_eq!(
        aliases.first().map(|a| a.placeholder.as_str()),
        Some("[Vdeadbeef01234567_1]")
    );
    assert_eq!(report.unrecoverable_placeholders.len(), 3);
    assert_eq!(
        report.boxes.iter().filter(|b| b.status == BoxLabelStatus::Legible).count(),
        1
    );
    // Top 2px blue accent border stays completely untouched on the wide labeled box too!
    for x in wide.x..wide.right() {
        assert_eq!(img.get_pixel(x, wide.y), Some([64, 156, 255]));
    }
    // All 3 narrow/tiny OpaqueUnrecoverable boxes remain uniform [18, 22, 32] across the ENTIRE
    // box (zero blue accent stripe and zero clipped text)!
    for rect in [tiny_4, tiny_6, narrow_60] {
        for y in rect.y..rect.bottom() {
            for x in rect.x..rect.right() {
                assert_eq!(img.get_pixel(x, y), Some([18, 22, 32]));
            }
        }
    }
    Ok(())
}
