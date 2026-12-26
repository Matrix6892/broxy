//! Unit, regression, and adversarial control tests for rule-only dense-form OCR crop cleaning,
//! wide-line CTC width preservation, boundary-preserving blocked-context verification, and
//! strict `sensitive_needles` routing on session `ProxyError::ResidualPii`.

use crate::{
    Failure, Result,
    domain::{
        deskew::DeskewTransform,
        image_buf::{Rect, RgbImageBuf},
        ocr_dbnet::{clean_ocr_line_crop, deoverlap_vertical_boxes, rec_preprocess_bgr},
        ocr_post::{OcrDocument, OcrGateConfig, OcrVerdict, assemble_and_assess},
        pdf_audit::{
            ApprovedSafeLine, EmittedPageVerifyInput, MaskPixelAudit, alnum_tokens_lowercase,
            tally_emitted_pdf_verification, text_contains_blocked_context_needle,
            verify_mask_boxes_pixels,
        },
        visual_vault::{RedactionRegion, TextStyle, apply_opaque_mask, draw_text_clipped},
    },
    shell::{
        live_gate::{GuardBlockReason, GuardedLineOutcome, guard_document_lines},
        ocr_orient::{AxisDPageTelemetry, OrientedPageScan},
        ort_ocr::OcrTimings,
        visual_pipeline::{
            ScanRedactionPlan, VisualAliasCounters, build_scan_redaction_plan,
        },
        w4_mobile_eval::W4_FIXTURE_ALIAS_EPOCH,
    },
};
use ab_glyph::FontRef;
use broxy_proxy::{GATE2_PROTOCOL_VERSION, Gate2Request};
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

fn load_sans() -> Result<Vec<u8>> {
    fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf").map_err(|_| Failure::Oracle)
}

fn count_dark_pixels(img: &RgbImageBuf) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            if img
                .get_pixel(x, y)
                .is_some_and(|[r, g, b]| r < 200 || g < 200 || b < 200)
            {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn count_non_white_pixels(img: &RgbImageBuf) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            if img
                .get_pixel(x, y)
                .is_some_and(|[r, g, b]| r < u8::MAX || g < u8::MAX || b < u8::MAX)
            {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn count_faint_pixels(img: &RgbImageBuf) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            if img.get_pixel(x, y).is_some_and(|[r, g, b]| {
                r >= 200
                    && g >= 200
                    && b >= 200
                    && (r < u8::MAX || g < u8::MAX || b < u8::MAX)
            }) {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn count_union_non_white_pixels(img: &RgbImageBuf, boxes: &[Rect]) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            let in_any = boxes
                .iter()
                .any(|b| x >= b.x && x < b.right() && y >= b.y && y < b.bottom());
            if in_any
                && img
                    .get_pixel(x, y)
                    .is_some_and(|[r, g, b]| r < u8::MAX || g < u8::MAX || b < u8::MAX)
            {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn make_doc(entries: Vec<(Rect, &str)>) -> Result<OcrDocument> {
    let raw = entries
        .into_iter()
        .map(|(r, t)| (r, t.to_owned(), 0.98_f32, 0.92_f32))
        .collect();
    match assemble_and_assess(raw, 120.0, OcrGateConfig::default()) {
        OcrVerdict::Readable(doc) => Ok(doc),
        OcrVerdict::FailClosed(_) => Err(Failure::Ocr),
    }
}

fn make_scan(entries: Vec<(Rect, &str)>, w: u32, h: u32) -> Result<OrientedPageScan> {
    Ok(OrientedPageScan {
        image: RgbImageBuf::new(w, h, [255, 255, 255])?,
        rotation_deg: 0,
        ocr_doc: make_doc(entries)?,
        ocr_time: OcrTimings::default(),
        barcodes: Vec::new(),
        faces: Vec::new(),
        stamps_sigs_nn: Vec::new(),
        residual_graphics: Vec::new(),
        dinov2: None,
        axis_d: AxisDPageTelemetry {
            orient_cls_ns: 0,
            orient_cls_conf: None,
            orient_fast_path: false,
            orient_attempts: 1,
            illum_ns: 0,
            illum_applied: false,
            deskew_ns: 0,
            skew_deg: 0.0,
            deskew_applied: false,
            chromatic_pixels_suppressed: 0,
            deskew_transform: DeskewTransform::identity(w, h),
        },
    })
}

fn ok_pixel_audit(boxes: usize) -> MaskPixelAudit {
    MaskPixelAudit {
        checked_boxes: boxes,
        failed_boxes: 0,
        max_unlabeled_variance: 1.0,
        min_dark_fraction: 1.0,
    }
}

#[test]
fn dense_crop_cleaner_removes_only_isolated_horizontal_rules_and_preserves_glyph_strokes()
-> Result<()> {
    // 1. Clean single-line crop (with interior diacritic dots) passes through byte-identical.
    let mut clean = RgbImageBuf::new(120, 24, [255, 255, 255])?;
    clean.fill_rect(Rect::new(22, 4, 2, 2)?, [20, 20, 20]);
    clean.fill_rect(Rect::new(26, 4, 2, 2)?, [20, 20, 20]);
    for x in [10_u32, 22, 36] {
        clean.fill_rect(Rect::new(x, 8, 8, 11)?, [20, 20, 20]);
    }
    assert_eq!(clean_ocr_line_crop(&clean), clean);

    // 2. Narrow single-cell box (w < 40) stays untouched even with a top table border.
    let mut narrow = RgbImageBuf::new(34, 26, [255, 255, 255])?;
    narrow.fill_rect(Rect::new(0, 1, 34, 2)?, [15, 15, 15]);
    narrow.fill_rect(Rect::new(10, 9, 4, 11)?, [15, 15, 15]);
    assert_eq!(clean_ocr_line_crop(&narrow), narrow);

    // 3. Isolated top horizontal rule (x=0..120, 75% of 160 px) + same-row glyph at x=135..143:
    //    erases ONLY the continuous rule pixels [0..120), preserving 100% of glyph & diacritic ink.
    let mut partial = RgbImageBuf::new(160, 26, [255, 255, 255])?;
    partial.fill_rect(Rect::new(0, 2, 120, 2)?, [10, 10, 10]);
    partial.fill_rect(Rect::new(135, 1, 8, 6)?, [20, 20, 20]);
    partial.fill_rect(Rect::new(24, 7, 6, 2)?, [20, 20, 20]);
    for x in [12_u32, 24, 38, 52, 70, 90, 115] {
        partial.fill_rect(Rect::new(x, 11, 7, 11)?, [20, 20, 20]);
    }
    let cleaned = clean_ocr_line_crop(&partial);
    assert_ne!(cleaned, partial);
    let expected_ink = 8 * 6 + 6 * 2 + 7 * 7 * 11;
    assert_eq!(count_dark_pixels(&cleaned), expected_ink);

    // 4. Bottom horizontal rule separated by light gap is removed cleanly, keeping all text ink.
    let mut bot_rule = RgbImageBuf::new(160, 26, [255, 255, 255])?;
    for x in [12_u32, 26, 40, 56, 74] {
        bot_rule.fill_rect(Rect::new(x, 4, 7, 11)?, [20, 20, 20]);
    }
    let text_ink = count_dark_pixels(&bot_rule);
    bot_rule.fill_rect(Rect::new(0, 22, 160, 2)?, [10, 10, 10]);
    assert_eq!(count_dark_pixels(&clean_ocr_line_crop(&bot_rule)), text_ink);

    // 5. Glyph horizontal crossbars touching y=0 (attached to vertical stems, e.g. Т/Г/П/5/7)
    //    have NO light separation gap and stay byte-identical.
    let mut stems = RgbImageBuf::new(120, 22, [255, 255, 255])?;
    stems.fill_rect(Rect::new(4, 0, 100, 2)?, [15, 15, 15]);
    stems.fill_rect(Rect::new(20, 2, 4, 14)?, [15, 15, 15]);
    stems.fill_rect(Rect::new(70, 2, 4, 14)?, [15, 15, 15]);
    assert_eq!(clean_ocr_line_crop(&stems), stems);
    Ok(())
}

fn render_stacked_edge_crop(
    font: &FontRef<'_>,
    w: u32,
    edge_text: &str,
    main_text: &str,
    at_top: bool,
) -> Result<RgbImageBuf> {
    let h = 44_u32;
    let mut crop = RgbImageBuf::new(w, h, [255, 255, 255])?;
    let clip = Rect::new(0, 0, w, h)?;
    let (edge_y, main_y) = if at_top { (0_u32, 16_u32) } else { (31_u32, 3_u32) };
    draw_text_clipped(
        &mut crop,
        font,
        4,
        edge_y,
        edge_text,
        TextStyle {
            px_size: 11.0,
            clip,
            color: [15, 15, 15],
        },
    );
    draw_text_clipped(
        &mut crop,
        font,
        4,
        main_y,
        main_text,
        TextStyle {
            px_size: 24.0,
            clip,
            color: [15, 15, 15],
        },
    );
    Ok(crop)
}

#[test]
fn stacked_edge_touching_pii_lines_lose_zero_glyph_pixels() -> Result<()> {
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let cases = [
        (99_u32, "Ким", "Оплата", true),
        (287_u32, "1234567890", "Сумма к оплате", true),
        (535_u32, "СНИЛС 901-234-560 12", "Сведения о застрахованном", true),
        (322_u32, "ИНН 7707083893", "Плательщик ООО", true),
        (322_u32, "ИНН 7707083893", "Плательщик ООО", false),
    ];
    for (w, edge_text, main_text, at_top) in cases {
        let crop = render_stacked_edge_crop(&font, w, edge_text, main_text, at_top)?;
        let before_ink = count_dark_pixels(&crop);
        assert!(before_ink > 100);
        let cleaned = clean_ocr_line_crop(&crop);
        assert_eq!(cleaned, crop, "edge-touching PII '{edge_text}' was modified");
        assert_eq!(count_dark_pixels(&cleaned), before_ink);
    }

    // Even when a real solid bottom horizontal form rule IS removed on a stacked crop,
    // 100% of upper edge-touching PII ("Ким") + main line glyph ink is preserved verbatim.
    let mut stacked_with_rule =
        render_stacked_edge_crop(&font, 140, "Ким", "Оплата", true)?;
    let glyph_ink = count_dark_pixels(&stacked_with_rule);
    stacked_with_rule.fill_rect(Rect::new(0, 41, 140, 2)?, [10, 10, 10]);
    let cleaned = clean_ocr_line_crop(&stacked_with_rule);
    assert_eq!(count_dark_pixels(&cleaned), glyph_ink);
    Ok(())
}

#[test]
fn faint_light_grey_text_loses_zero_pixels_during_rule_cleanup_and_recentering() -> Result<()> {
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;

    // 1. Exact Astra Max #2 reproducer: 160x48 crop with dark main line (RGB 15) + separate
    //    horizontal rule + faint light-grey "Ким" (RGB 200) in upper edge rows.
    let mut crop = RgbImageBuf::new(160, 48, [255, 255, 255])?;
    let clip = Rect::new(0, 0, 160, 48)?;
    draw_text_clipped(
        &mut crop,
        &font,
        6,
        2,
        "Ким",
        TextStyle {
            px_size: 13.0,
            clip,
            color: [200, 200, 200],
        },
    );
    let kim_faint_only = count_faint_pixels(&crop);
    assert!(kim_faint_only >= 100, "expected >=100 faint RGB 200 pixels for 'Ким', got {kim_faint_only}");
    assert_eq!(count_dark_pixels(&crop), 0);

    draw_text_clipped(
        &mut crop,
        &font,
        6,
        18,
        "Оплата",
        TextStyle {
            px_size: 20.0,
            clip,
            color: [15, 15, 15],
        },
    );
    let expected_non_white = count_non_white_pixels(&crop);
    let expected_faint = count_faint_pixels(&crop);
    let expected_dark = count_dark_pixels(&crop);
    assert!(expected_dark > 100);

    // Add isolated bottom horizontal rule (100% width, 2 px thick, clean gap above).
    let mut with_rule = crop.clone();
    with_rule.fill_rect(Rect::new(0, 44, 160, 2)?, [10, 10, 10]);
    let cleaned = clean_ocr_line_crop(&with_rule);
    assert_ne!(cleaned, with_rule, "isolated horizontal rule should be erased");
    assert_eq!(count_dark_pixels(&cleaned), expected_dark);
    assert_eq!(count_faint_pixels(&cleaned), expected_faint);
    assert_eq!(count_non_white_pixels(&cleaned), expected_non_white);

    // 2. Even fainter RGB 230 digits + RGB 235 "Ким" with a top isolated horizontal rule
    //    also lose 0 / N pixels during rule cleanup and recentering.
    let mut ultra_faint = RgbImageBuf::new(160, 48, [255, 255, 255])?;
    draw_text_clipped(
        &mut ultra_faint,
        &font,
        6,
        11,
        "Оплата",
        TextStyle {
            px_size: 16.0,
            clip,
            color: [15, 15, 15],
        },
    );
    let dark_only_faint = count_faint_pixels(&ultra_faint);
    draw_text_clipped(
        &mut ultra_faint,
        &font,
        6,
        32,
        "1234567890",
        TextStyle {
            px_size: 13.0,
            clip,
            color: [230, 230, 230],
        },
    );
    draw_text_clipped(
        &mut ultra_faint,
        &font,
        110,
        32,
        "Ким",
        TextStyle {
            px_size: 13.0,
            clip,
            color: [235, 235, 235],
        },
    );
    let ultra_non_white = count_non_white_pixels(&ultra_faint);
    let ultra_faint_px = count_faint_pixels(&ultra_faint);
    let ultra_dark = count_dark_pixels(&ultra_faint);
    assert!(ultra_faint_px > dark_only_faint + 150);

    let mut ultra_with_rule = ultra_faint.clone();
    ultra_with_rule.fill_rect(Rect::new(0, 2, 160, 2)?, [10, 10, 10]);
    let ultra_cleaned = clean_ocr_line_crop(&ultra_with_rule);
    assert_ne!(ultra_cleaned, ultra_with_rule);
    assert_eq!(count_dark_pixels(&ultra_cleaned), ultra_dark);
    assert_eq!(count_faint_pixels(&ultra_cleaned), ultra_faint_px);
    assert_eq!(count_non_white_pixels(&ultra_cleaned), ultra_non_white);

    // 3. Faint RGB 200 "Ким" directly touching `re` below a dark horizontal rule loses 0 pixels,
    //    while a 1 px uniform anti-aliased rule fringe (`RGB 219`) with white far side is cleaned
    //    without touching faint `RGB 200` "Ким" elsewhere in the crop.
    let mut adjacent = RgbImageBuf::new(160, 48, [255, 255, 255])?;
    draw_text_clipped(
        &mut adjacent,
        &font,
        6,
        4,
        "Ким",
        TextStyle {
            px_size: 13.0,
            clip,
            color: [200, 200, 200],
        },
    );
    draw_text_clipped(
        &mut adjacent,
        &font,
        6,
        22,
        "Оплата",
        TextStyle {
            px_size: 18.0,
            clip,
            color: [15, 15, 15],
        },
    );
    let adj_faint = count_faint_pixels(&adjacent);
    let adj_non_white = count_non_white_pixels(&adjacent);
    let mut adj_with_rule = adjacent.clone();
    adj_with_rule.fill_rect(Rect::new(0, 1, 160, 1)?, [219, 219, 219]);
    adj_with_rule.fill_rect(Rect::new(0, 2, 160, 2)?, [10, 10, 10]);
    let adj_cleaned = clean_ocr_line_crop(&adj_with_rule);
    assert_ne!(adj_cleaned, adj_with_rule);
    assert_eq!(count_faint_pixels(&adj_cleaned), adj_faint);
    assert_eq!(count_non_white_pixels(&adj_cleaned), adj_non_white);

    // 4. Faint RGB 200/230 overhang in `deoverlap_vertical_boxes` loses 0 union pixels.
    let mut faint_overhang = RgbImageBuf::new(240, 80, [255, 255, 255])?;
    faint_overhang.fill_rect(Rect::new(80, 14, 120, 10)?, [20, 20, 20]);
    faint_overhang.fill_rect(Rect::new(25, 24, 30, 4)?, [200, 200, 200]);
    faint_overhang.fill_rect(Rect::new(60, 24, 10, 4)?, [230, 230, 230]);
    faint_overhang.fill_rect(Rect::new(25, 32, 175, 10)?, [20, 20, 20]);
    let orig_boxes = vec![Rect::new(75, 10, 130, 22)?, Rect::new(20, 24, 185, 24)?];
    let mut after_boxes = orig_boxes.clone();
    deoverlap_vertical_boxes(&faint_overhang, &mut after_boxes);
    assert_eq!(after_boxes, orig_boxes);
    assert_eq!(
        count_union_non_white_pixels(&faint_overhang, &after_boxes),
        count_union_non_white_pixels(&faint_overhang, &orig_boxes)
    );
    Ok(())
}

#[test]
fn rule_width_threshold_uses_exact_70_percent_without_floor_rounding() -> Result<()> {
    // Width 41: 28/41 = 68.29% (< 70%) MUST NOT be erased, while 29/41 = 70.73% (>= 70%) IS erased.
    let mut base_41 = RgbImageBuf::new(41, 16, [255, 255, 255])?;
    base_41.fill_rect(Rect::new(6, 7, 24, 7)?, [20, 20, 20]);
    let text_ink_41 = count_non_white_pixels(&base_41);

    let mut run_28 = base_41.clone();
    run_28.fill_rect(Rect::new(0, 1, 28, 2)?, [10, 10, 10]);
    assert_eq!(
        clean_ocr_line_crop(&run_28),
        run_28,
        "28/41 (68.29%) must NOT trigger >=70% rule erasure"
    );

    let mut run_29 = base_41.clone();
    run_29.fill_rect(Rect::new(0, 1, 29, 2)?, [10, 10, 10]);
    let cleaned_29 = clean_ocr_line_crop(&run_29);
    assert_ne!(
        cleaned_29, run_29,
        "29/41 (70.73%) must trigger >=70% rule erasure"
    );
    assert_eq!(count_non_white_pixels(&cleaned_29), text_ink_41);

    // Boundary check at width 101: 70/101 = 69.31% NOT erased, 71/101 = 70.30% IS erased.
    let mut base_101 = RgbImageBuf::new(101, 18, [255, 255, 255])?;
    base_101.fill_rect(Rect::new(10, 8, 50, 7)?, [20, 20, 20]);
    let text_ink_101 = count_non_white_pixels(&base_101);

    let mut run_70 = base_101.clone();
    run_70.fill_rect(Rect::new(0, 1, 70, 2)?, [10, 10, 10]);
    assert_eq!(clean_ocr_line_crop(&run_70), run_70);

    let mut run_71 = base_101.clone();
    run_71.fill_rect(Rect::new(0, 1, 71, 2)?, [10, 10, 10]);
    let cleaned_71 = clean_ocr_line_crop(&run_71);
    assert_ne!(cleaned_71, run_71);
    assert_eq!(count_non_white_pixels(&cleaned_71), text_ink_101);
    Ok(())
}

fn count_union_dark_pixels(img: &RgbImageBuf, boxes: &[Rect]) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            let in_any = boxes
                .iter()
                .any(|b| x >= b.x && x < b.right() && y >= b.y && y < b.bottom());
            if in_any
                && img
                    .get_pixel(x, y)
                    .is_some_and(|[r, g, b]| r < 200 || g < 200 || b < 200)
            {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

#[test]
fn vertical_deoverlap_splits_white_valleys_losslessly_and_never_drops_overhang_pii() -> Result<()> {
    // 1. Two vertically adjacent lines with DBNet unclip overlap (6 px) and 4 px white valley.
    let mut page = RgbImageBuf::new(240, 80, [255, 255, 255])?;
    page.fill_rect(Rect::new(20, 15, 160, 10)?, [20, 20, 20]);
    page.fill_rect(Rect::new(20, 31, 150, 10)?, [20, 20, 20]);
    let mut boxes = vec![Rect::new(15, 10, 175, 22)?, Rect::new(15, 26, 168, 22)?];
    let before_union = count_union_dark_pixels(&page, &boxes);
    deoverlap_vertical_boxes(&page, &mut boxes);
    let b0 = *boxes.first().ok_or(Failure::Ocr)?;
    let b1 = *boxes.get(1).ok_or(Failure::Ocr)?;
    assert!(!b0.intersects(b1));
    assert_eq!(count_union_dark_pixels(&page, &boxes), before_union);
    assert_eq!(count_dark_pixels(&page.crop(b0)?), 160 * 10);
    assert_eq!(count_dark_pixels(&page.crop(b1)?), 150 * 10);

    // 2. Adversarial overhang control: tiny PII ink sits in `bot \ top` above the valley;
    //    deoverlap MUST refuse to shrink `bot` so zero dark pixels are ever dropped.
    let mut overhang_page = RgbImageBuf::new(240, 80, [255, 255, 255])?;
    overhang_page.fill_rect(Rect::new(80, 14, 120, 10)?, [20, 20, 20]);
    overhang_page.fill_rect(Rect::new(25, 24, 30, 4)?, [20, 20, 20]);
    overhang_page.fill_rect(Rect::new(25, 32, 175, 10)?, [20, 20, 20]);
    let orig = vec![Rect::new(75, 10, 130, 22)?, Rect::new(20, 24, 185, 24)?];
    let mut checked = orig.clone();
    deoverlap_vertical_boxes(&overhang_page, &mut checked);
    assert_eq!(checked, orig);
    assert_eq!(
        count_union_dark_pixels(&overhang_page, &checked),
        count_union_dark_pixels(&overhang_page, &orig)
    );
    Ok(())
}

#[test]
fn wide_dense_form_crop_preserves_ctc_width_and_real_pii_under_rule_stays_masked() -> Result<()> {
    let wide = RgbImageBuf::new(914, 23, [255, 255, 255])?;
    let (_tensor_wide, w_wide) = rec_preprocess_bgr(&wide, 48, 2048)?;
    assert!(w_wide > 1800 && w_wide <= 2048);
    let normal = RgbImageBuf::new(240, 24, [255, 255, 255])?;
    let (_tensor_norm, w_norm) = rec_preprocess_bgr(&normal, 48, 2048)?;
    assert_eq!(w_norm, 480);

    // Real PII rendered under a dense horizontal form rule retains 100% of its exact PII ink
    // after `clean_ocr_line_crop` AND masks with 0 failed boxes.
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let mut page = RgbImageBuf::new(820, 120, [255, 255, 255])?;
    let line_box = Rect::new(20, 20, 760, 42)?;
    draw_text_clipped(
        &mut page,
        &font,
        28,
        32,
        "Заявитель: Дима СНИЛС 901-234-560 12",
        TextStyle {
            px_size: 22.0,
            clip: line_box,
            color: [15, 15, 15],
        },
    );
    let expected_pii_ink = count_dark_pixels(&page.crop(line_box)?);
    assert!(expected_pii_ink > 600);
    page.fill_rect(Rect::new(20, 24, 760, 2)?, [10, 10, 10]);
    let cleaned = clean_ocr_line_crop(&page.crop(line_box)?);
    assert_eq!(count_dark_pixels(&cleaned), expected_pii_ink);

    let report = apply_opaque_mask(
        &mut page,
        &[RedactionRegion {
            bbox: line_box,
            placeholder: "[Ve804000020261224_1]".to_owned(),
            original_text: "Заявитель: Дима СНИЛС 901-234-560 12".to_owned(),
        }],
        &ttf,
    )?;
    let px_audit = verify_mask_boxes_pixels(&page, page.width, page.height, &report.boxes);
    assert_eq!(px_audit.checked_boxes, 1);
    assert_eq!(px_audit.failed_boxes, 0);
    Ok(())
}

struct DenseContextFixture {
    addr_box: Rect,
    ship_box: Rect,
    recv_box: Rect,
    masked_boxes: Vec<Rect>,
    plan: ScanRedactionPlan,
}

fn build_dense_context_fixture() -> Result<DenseContextFixture> {
    let addr_box = Rect::new(156, 107, 46, 23)?;
    let ship_box = Rect::new(155, 142, 175, 22)?;
    let recv_box = Rect::new(155, 158, 168, 22)?;
    let fio1_box = Rect::new(556, 586, 50, 20)?;
    let fio2_box = Rect::new(1126, 586, 50, 20)?;
    let pii_box = Rect::new(40, 300, 320, 30)?;
    let scan = make_scan(
        vec![
            (addr_box, "Адрес"),
            (ship_box, "Грузоотправитель и его адрес"),
            (recv_box, "Грузополучатель и его адрес"),
            (fio1_box, "(ФИО)"),
            (fio2_box, "(ФиО)"),
            (pii_box, "Ответственный: Дима"),
        ],
        1200,
        800,
    )?;
    let outcomes = vec![
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            block_reason: GuardBlockReason::Gate2FailClosed,
            redacted_spans: vec!["Адрес".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome::default(),
        GuardedLineOutcome::default(),
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            block_reason: GuardBlockReason::Gate2FailClosed,
            redacted_spans: vec!["(ФИО)".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            block_reason: GuardBlockReason::Gate2FailClosed,
            redacted_spans: vec!["(ФиО)".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome {
            redacted: true,
            entity_tags: vec!["ФизЛицо".to_owned()],
            redacted_spans: vec!["Дима".to_owned()],
            ..GuardedLineOutcome::default()
        },
    ];
    let mut aliases = Vec::new();
    let mut counters = VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH);
    let plan = build_scan_redaction_plan(&scan, &outcomes, 6, &mut aliases, &mut counters);
    Ok(DenseContextFixture {
        addr_box,
        ship_box,
        recv_box,
        masked_boxes: vec![addr_box, fio1_box, fio2_box, pii_box],
        plan,
    })
}

#[test]
fn blocked_context_verification_allows_pass1_approved_safe_phrases_but_blocks_all_leaks()
-> Result<()> {
    let fx = build_dense_context_fixture()?;
    assert_eq!(fx.plan.sensitive_needles, vec!["Дима"]);
    assert_eq!(fx.plan.blocked_context_needles, vec!["Адрес", "(ФИО)"]);
    assert_eq!(fx.plan.approved_safe_lines.len(), 2);

    let clean_emitted = make_doc(vec![
        (fx.ship_box, "Грузоотправитель и его адрес"),
        (fx.recv_box, "Грузополучатель и его адрес"),
    ])?;
    let rep_ok = tally_emitted_pdf_verification(
        &[EmittedPageVerifyInput {
            expectation_present: true,
            verdict: OcrVerdict::Readable(clean_emitted),
            needles: fx.plan.sensitive_needles.clone(),
            blocked_context_needles: fx.plan.blocked_context_needles.clone(),
            mapped_redacted_boxes: fx.masked_boxes.clone(),
            mapped_safe_lines: fx.plan.approved_safe_lines.clone(),
            pixel_audit: ok_pixel_audit(4),
            faces_after: 0,
            barcodes_after: 0,
        }],
        1,
    );
    assert_eq!(rep_ok.text_leaks, Some(0));
    assert!(rep_ok.all_pages_verified);

    // Real PII "Дима" ALWAYS fails closed because strict PII lives in `sensitive_needles`.
    let pii_leak_doc = make_doc(vec![
        (fx.ship_box, "Грузоотправитель и его адрес"),
        (fx.recv_box, "Ответственный сотрудник Дима"),
    ])?;
    let mut pii_safe = fx.plan.approved_safe_lines.clone();
    pii_safe.push(ApprovedSafeLine {
        bbox: fx.recv_box,
        text: "Ответственный сотрудник Дима".to_owned(),
    });
    let rep_pii = tally_emitted_pdf_verification(
        &[EmittedPageVerifyInput {
            expectation_present: true,
            verdict: OcrVerdict::Readable(pii_leak_doc),
            needles: fx.plan.sensitive_needles.clone(),
            blocked_context_needles: fx.plan.blocked_context_needles.clone(),
            mapped_redacted_boxes: fx.masked_boxes.clone(),
            mapped_safe_lines: pii_safe,
            pixel_audit: ok_pixel_audit(4),
            faces_after: 0,
            barcodes_after: 0,
        }],
        1,
    );
    assert_eq!(rep_pii.text_leaks, Some(1));
    assert!(!rep_pii.all_pages_verified);
    assert_blocked_context_adversarial_controls(&fx)
}

fn assert_blocked_context_adversarial_controls(fx: &DenseContextFixture) -> Result<()> {
    let in_mask_doc = make_doc(vec![(fx.addr_box, "Адрес")])?;
    assert!(text_contains_blocked_context_needle(
        &in_mask_doc,
        "Адрес",
        &fx.masked_boxes,
        &fx.plan.approved_safe_lines,
    ));

    let tampered_doc = make_doc(vec![(fx.recv_box, "Адрес: Петров")])?;
    assert!(text_contains_blocked_context_needle(
        &tampered_doc,
        "Адрес",
        &fx.masked_boxes,
        &fx.plan.approved_safe_lines,
    ));

    let revealed_box = Rect::new(1045, 753, 56, 24)?;
    let revealed_doc = make_doc(vec![(revealed_box, "(ФиО)")])?;
    assert!(text_contains_blocked_context_needle(
        &revealed_doc,
        "(ФИО)",
        &fx.masked_boxes,
        &[ApprovedSafeLine {
            bbox: revealed_box,
            text: "(Фо.)".to_owned(),
        }],
    ));

    // Loose spatial overlap (iou = 0.60 < 0.75) fails closed even for identical safe text.
    let shifted_recv = Rect::new(155, 158, 280, 22)?;
    let shifted_doc = make_doc(vec![(shifted_recv, "Грузополучатель и его адрес")])?;
    assert!(text_contains_blocked_context_needle(
        &shifted_doc,
        "Адрес",
        &fx.masked_boxes,
        &fx.plan.approved_safe_lines,
    ));

    // Pass-1 safe bbox intersecting a masked region fails closed even if Pass-2 shifted outside.
    let mask_overlap_box = Rect::new(300, 158, 40, 22)?;
    let pass2_shifted = Rect::new(155, 158, 145, 22)?;
    let pass2_doc = make_doc(vec![(pass2_shifted, "Грузополучатель и его адрес")])?;
    assert!(text_contains_blocked_context_needle(
        &pass2_doc,
        "Адрес",
        &[mask_overlap_box],
        &fx.plan.approved_safe_lines,
    ));
    Ok(())
}

#[test]
fn blocked_surname_cannot_escape_via_boundary_collapse_or_single_token_match() -> Result<()> {
    assert_eq!(alnum_tokens_lowercase("Иванов К.А."), vec!["иванов", "к", "а"]);
    assert_eq!(alnum_tokens_lowercase("Ивановка"), vec!["ивановка"]);

    let safe_box = Rect::new(100, 100, 120, 24)?;
    let overlap_50_box = Rect::new(100, 100, 240, 24)?;
    let blocked_box = Rect::new(100, 220, 90, 24)?;
    let approved = vec![ApprovedSafeLine {
        bbox: safe_box,
        text: "Ивановка".to_owned(),
    }];

    // Reproducer at 50% overlap AND at 100% overlap: "Иванов К.А." NEVER matches "Ивановка".
    for pass2_box in [overlap_50_box, safe_box] {
        let leaked_doc = make_doc(vec![(pass2_box, "Иванов К.А.")])?;
        assert!(text_contains_blocked_context_needle(
            &leaked_doc,
            "Иванов",
            &[blocked_box],
            &approved,
        ));
        let rep = tally_emitted_pdf_verification(
            &[EmittedPageVerifyInput {
                expectation_present: true,
                verdict: OcrVerdict::Readable(leaked_doc),
                needles: Vec::new(),
                blocked_context_needles: vec!["Иванов".to_owned()],
                mapped_redacted_boxes: vec![blocked_box],
                mapped_safe_lines: approved.clone(),
                pixel_audit: ok_pixel_audit(1),
                faces_after: 0,
                barcodes_after: 0,
            }],
            1,
        );
        assert_eq!(rep.text_leaks, Some(1));
        assert!(!rep.all_pages_verified);
    }

    // Equal token count (1 token <= 1 token) also fails closed even for identical text.
    let single_tok_doc = make_doc(vec![(safe_box, "Ивановка")])?;
    assert!(text_contains_blocked_context_needle(
        &single_tok_doc,
        "Иванов",
        &[blocked_box],
        &approved,
    ));
    Ok(())
}

#[test]
fn blocked_email_and_punctuation_mutations_fail_closed_with_gate1_defense_in_depth() -> Result<()> {
    let safe_box = Rect::new(100, 100, 200, 24)?;
    let iou_75_box = Rect::new(100, 100, 150, 24)?;
    let blocked_box = Rect::new(100, 220, 90, 24)?;
    let approved = vec![ApprovedSafeLine {
        bbox: safe_box,
        text: "ivanov example org".to_owned(),
    }];

    // Exact R2 reproducer at IoU 1.00 and IoU 0.75: "ivanov@example.org" NEVER matches
    // "ivanov example org" (exact punctuation equality + deterministic Gate-1 email guard).
    for pass2_box in [safe_box, iou_75_box] {
        let leaked_doc = make_doc(vec![(pass2_box, "ivanov@example.org")])?;
        assert!(text_contains_blocked_context_needle(
            &leaked_doc,
            "ivanov",
            &[blocked_box],
            &approved,
        ));
        let rep = tally_emitted_pdf_verification(
            &[EmittedPageVerifyInput {
                expectation_present: true,
                verdict: OcrVerdict::Readable(leaked_doc),
                needles: Vec::new(),
                blocked_context_needles: vec!["ivanov".to_owned()],
                mapped_redacted_boxes: vec![blocked_box],
                mapped_safe_lines: approved.clone(),
                pixel_audit: ok_pixel_audit(1),
                faces_after: 0,
                barcodes_after: 0,
            }],
            1,
        );
        assert_eq!(rep.text_leaks, Some(1));
        assert!(!rep.all_pages_verified);
    }

    // Defense-in-depth: even if Pass-1 safe text matched verbatim, deterministic Gate 1
    // (`scan_ru_pii`) detects email PII on "ivanov@example.org" and refuses exemption.
    let exact_email_doc = make_doc(vec![(safe_box, "ivanov@example.org")])?;
    assert!(text_contains_blocked_context_needle(
        &exact_email_doc,
        "ivanov",
        &[blocked_box],
        &[ApprovedSafeLine {
            bbox: safe_box,
            text: "ivanov@example.org".to_owned(),
        }],
    ));
    Ok(())
}

#[test]
fn punctuation_mutations_fail_closed_while_exact_blank_form_context_passes() -> Result<()> {
    let safe_box = Rect::new(100, 100, 200, 24)?;
    let blocked_box = Rect::new(100, 220, 90, 24)?;
    let mutation_cases = [
        ("client 916 123 45 67", "916", "client +7-916-123-45-67"),
        ("host example org path", "example", "host https://example.org/path"),
        ("ivanov petrov dept", "ivanov", "ivanov/petrov:dept"),
    ];
    for (safe_txt, needle, mutated_txt) in mutation_cases {
        let mutated_doc = make_doc(vec![(safe_box, mutated_txt)])?;
        assert!(text_contains_blocked_context_needle(
            &mutated_doc,
            needle,
            &[blocked_box],
            &[ApprovedSafeLine {
                bbox: safe_box,
                text: safe_txt.to_owned(),
            }],
        ));
    }

    let form_doc = make_doc(vec![(safe_box, "Грузоотправитель  и его адрес")])?;
    assert!(!text_contains_blocked_context_needle(
        &form_doc,
        "Адрес",
        &[blocked_box],
        &[ApprovedSafeLine {
            bbox: safe_box,
            text: "Грузоотправитель и его адрес".to_owned(),
        }],
    ));
    Ok(())
}

fn handle_mock_residual_conn(stream: &mut UnixStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let Ok(req) = serde_json::from_slice::<Gate2Request>(&raw) else {
        return Ok(());
    };
    let reply = if req.text == "Ответственный: Дима" {
        let a = "Ответственный";
        let b = "Дима";
        let b_pos = req.text.find(b).unwrap_or(0);
        json!({
            "protocol": GATE2_PROTOCOL_VERSION,
            "request_id": req.request_id,
            "verdict": "sensitive",
            "spans": [
                {"start_byte": 0, "end_byte": a.len(), "text": a, "kind": "person"},
                {"start_byte": b_pos, "end_byte": b_pos + b.len(), "text": b, "kind": "person"},
            ],
        })
    } else {
        json!({
            "protocol": GATE2_PROTOCOL_VERSION,
            "request_id": req.request_id,
            "verdict": "safe",
            "spans": [],
        })
    };
    if let Ok(wire) = serde_json::to_string(&reply) {
        stream.write_all(wire.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
    }
    Ok(())
}

struct MockResidualServer {
    dir: std::path::PathBuf,
    sock: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    srv: thread::JoinHandle<()>,
}

fn start_mock_residual_server() -> Result<MockResidualServer> {
    let dir = std::env::temp_dir().join(format!("rp{:x}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;
    }
    fs::create_dir_all(&dir).map_err(|_| Failure::Export)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|_| Failure::Export)?;
    let sock = dir.join("g.s");
    let listener = UnixListener::bind(&sock).map_err(|_| Failure::Export)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).map_err(|_| Failure::Export)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Failure::Export)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if handle_mock_residual_conn(&mut stream).is_err() {
                        // Peer closed early; keep serving.
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok(MockResidualServer {
        dir,
        sock,
        stop,
        srv,
    })
}

#[test]
fn residual_pii_error_sets_block_reason_and_routes_to_strict_sensitive_needles() -> Result<()> {
    let server = start_mock_residual_server()?;
    let second_line = "Ответственный за правильность оформления факта хозяйственной жизни";
    let input_lines = vec!["Ответственный: Дима".to_owned(), second_line.to_owned()];
    let outcome = guard_document_lines(&server.sock, &input_lines)?;
    server.stop.store(true, Ordering::SeqCst);
    if UnixStream::connect(&server.sock).is_ok() {
        // Woke listener cleanly.
    }
    if server.srv.join().is_err() {
        return Err(Failure::Guard);
    }
    fs::remove_dir_all(&server.dir).map_err(|_| Failure::Export)?;

    let line0 = outcome.per_line.first().ok_or(Failure::Guard)?;
    let line1 = outcome.per_line.get(1).ok_or(Failure::Guard)?;
    assert_eq!(line0.block_reason, GuardBlockReason::None);
    assert!(line1.redacted && line1.blocked_fail_closed);
    assert_eq!(line1.block_reason, GuardBlockReason::ResidualPii);

    let box0 = Rect::new(20, 20, 260, 28)?;
    let box1 = Rect::new(20, 80, 500, 28)?;
    let scan = make_scan(vec![(box0, "Ответственный: Дима"), (box1, second_line)], 800, 200)?;
    let mut aliases = Vec::new();
    let mut counters = VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH);
    let plan = build_scan_redaction_plan(&scan, &outcome.per_line, 2, &mut aliases, &mut counters);
    assert_eq!(
        plan.regions.get(1).map(|r| r.placeholder.as_str()),
        Some("[BLOCKED_1]")
    );
    assert_eq!(aliases.len(), 1);
    assert!(plan.sensitive_needles.iter().any(|n| n == second_line));
    assert!(plan.blocked_context_needles.is_empty());
    Ok(())
}

#[test]
fn standalone_residual_pii_block_never_gets_context_exemption_on_pass2() -> Result<()> {
    let solo_box = Rect::new(40, 40, 120, 24)?;
    let ctx_box = Rect::new(40, 120, 320, 24)?;
    let solo_scan = make_scan(
        vec![(solo_box, "Иванов"), (ctx_box, "Подпись клиента Иванов")],
        600,
        240,
    )?;
    let solo_outcomes = vec![
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            block_reason: GuardBlockReason::ResidualPii,
            redacted_spans: vec!["Иванов".to_owned()],
            ..GuardedLineOutcome::default()
        },
        GuardedLineOutcome::default(),
    ];
    let mut aliases = Vec::new();
    let mut counters = VisualAliasCounters::with_epoch(W4_FIXTURE_ALIAS_EPOCH);
    let solo_plan =
        build_scan_redaction_plan(&solo_scan, &solo_outcomes, 2, &mut aliases, &mut counters);
    assert_eq!(solo_plan.sensitive_needles, vec!["Иванов"]);
    assert!(solo_plan.blocked_context_needles.is_empty());

    let emitted = make_doc(vec![(ctx_box, "Подпись клиента Иванов")])?;
    let rep = tally_emitted_pdf_verification(
        &[EmittedPageVerifyInput {
            expectation_present: true,
            verdict: OcrVerdict::Readable(emitted),
            needles: solo_plan.sensitive_needles,
            blocked_context_needles: solo_plan.blocked_context_needles,
            mapped_redacted_boxes: vec![solo_box],
            mapped_safe_lines: solo_plan.approved_safe_lines,
            pixel_audit: ok_pixel_audit(1),
            faces_after: 0,
            barcodes_after: 0,
        }],
        1,
    );
    assert_eq!(rep.text_leaks, Some(1));
    assert!(!rep.all_pages_verified);
    Ok(())
}

fn count_exact_color_pixels(img: &RgbImageBuf, color: [u8; 3]) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            if img.get_pixel(x, y) == Some(color) {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn count_visible_ink_pixels(img: &RgbImageBuf) -> usize {
    let mut count = 0_usize;
    for y in 0..img.height {
        for x in 0..img.width {
            if img
                .get_pixel(x, y)
                .is_some_and(|[r, g, b]| r < 250 || g < 250 || b < 250)
            {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

#[test]
fn faint_strokes_and_minus_glyph_embedded_in_rule_fringe_never_get_erased() -> Result<()> {
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let colors: [[u8; 3]; 5] = [
        [200, 200, 200],
        [230, 230, 230],
        [235, 235, 235],
        [205, 218, 245],
        [245, 214, 203],
    ];

    // 1. Astra P1 #1 exact reproducer: 96x40 crop, full-width RGB 10 rule at y=2, uniform RGB 219
    //    fringe at y=3, 7 faint pixels at x=12..19, y=3, and dark 25x9 content at (12, 20).
    for color in colors {
        let mut crop = RgbImageBuf::new(96, 40, [255, 255, 255])?;
        crop.fill_rect(Rect::new(0, 2, 96, 1)?, [10, 10, 10]);
        crop.fill_rect(Rect::new(0, 3, 96, 1)?, [219, 219, 219]);
        crop.fill_rect(Rect::new(12, 3, 7, 1)?, color);
        crop.fill_rect(Rect::new(12, 20, 25, 9)?, [15, 15, 15]);
        assert_eq!(count_exact_color_pixels(&crop, color), 7);

        let cleaned = clean_ocr_line_crop(&crop);
        assert_eq!(
            count_exact_color_pixels(&cleaned, color),
            7,
            "faint stroke {color:?} embedded in RGB 219 rule fringe lost pixels"
        );
        assert_eq!(count_dark_pixels(&cleaned), 25 * 9);
    }

    // 2. Real 7 px Liberation Sans '−' (U+2212) at (12, 0) overlapping the y=3 RGB 219 rule fringe
    //    in all 5 faint/pastel colors preserves 4/4 rendered minus pixels untouched.
    let clip = Rect::new(0, 0, 96, 40)?;
    for color in colors {
        let mut crop = RgbImageBuf::new(96, 40, [255, 255, 255])?;
        crop.fill_rect(Rect::new(0, 2, 96, 1)?, [10, 10, 10]);
        crop.fill_rect(Rect::new(0, 3, 96, 1)?, [219, 219, 219]);
        crop.fill_rect(Rect::new(12, 20, 25, 9)?, [15, 15, 15]);
        draw_text_clipped(
            &mut crop,
            &font,
            12,
            0,
            "\u{2212}",
            TextStyle {
                px_size: 7.0,
                clip,
                color,
            },
        );
        let mut expected_minus: Vec<[u8; 3]> = Vec::new();
        for x in 0..96 {
            if let Some(px) = crop.get_pixel(x, 3)
                && px != [219, 219, 219]
            {
                expected_minus.push(px);
            }
        }
        assert_eq!(expected_minus.len(), 4, "expected 4 U+2212 pixels on y=3 for {color:?}");

        let cleaned = clean_ocr_line_crop(&crop);
        let mut surviving = 0_usize;
        for px in &expected_minus {
            if count_exact_color_pixels(&cleaned, *px) > 0 {
                surviving = surviving.saturating_add(1);
            }
        }
        assert_eq!(
            surviving, 4,
            "U+2212 minus pixels in {color:?} on y=3 rule fringe were erased"
        );
        assert_eq!(count_dark_pixels(&cleaned), 25 * 9);
    }
    Ok(())
}

#[test]
fn deoverlap_never_splits_faint_glyphs_across_independent_ocr_crops() -> Result<()> {
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let clip = Rect::new(0, 0, 96, 40)?;
    let orig_boxes = vec![Rect::new(0, 0, 80, 24)?, Rect::new(16, 16, 80, 24)?];

    // 1. Astra P1 #2 exact reproducer: 96x40 page, overlapping (0,0,80,24) and (16,16,80,24),
    //    13 px Liberation Sans "Ким" at (25, 13) in RGB 200, 230, 235, 249.
    for shade in [200_u8, 230, 235, 249] {
        let mut page = RgbImageBuf::new(96, 40, [255, 255, 255])?;
        draw_text_clipped(
            &mut page,
            &font,
            25,
            13,
            "Ким",
            TextStyle {
                px_size: 13.0,
                clip,
                color: [shade, shade, shade],
            },
        );
        let total_ink = count_visible_ink_pixels(&page);
        assert!(total_ink >= 5, "expected visible ink for RGB {shade} 'Ким'");

        let mut boxes = orig_boxes.clone();
        deoverlap_vertical_boxes(&page, &mut boxes);
        let max_single_crop_ink = boxes
            .iter()
            .filter_map(|b| page.crop(*b).ok())
            .map(|c| count_visible_ink_pixels(&c))
            .max()
            .unwrap_or(0);
        assert_eq!(
            max_single_crop_ink, total_ink,
            "no single crop retained 100% of RGB {shade} 'Ким'"
        );
        if shade <= 235 {
            assert_eq!(
                boxes, orig_boxes,
                "deoverlap split through faint RGB {shade} 'Ким'"
            );
        }
    }

    // 2. Connected H-shaped glyph spanning y=16..24 inside the overlap in all 6 faint/pastel colors.
    let h_colors: [[u8; 3]; 6] = [
        [200, 200, 200],
        [230, 230, 230],
        [235, 235, 235],
        [249, 249, 249],
        [205, 218, 245],
        [245, 214, 203],
    ];
    for color in h_colors {
        let mut page = RgbImageBuf::new(96, 40, [255, 255, 255])?;
        page.fill_rect(Rect::new(30, 16, 2, 8)?, color);
        page.fill_rect(Rect::new(40, 16, 2, 8)?, color);
        page.fill_rect(Rect::new(32, 19, 8, 2)?, color);
        let total_ink = count_visible_ink_pixels(&page);
        assert_eq!(total_ink, 2 * 8 + 2 * 8 + 8 * 2);

        let mut boxes = orig_boxes.clone();
        deoverlap_vertical_boxes(&page, &mut boxes);
        assert_eq!(
            boxes, orig_boxes,
            "deoverlap split connected H-glyph in {color:?}"
        );
        let max_single_crop_ink = boxes
            .iter()
            .filter_map(|b| page.crop(*b).ok())
            .map(|c| count_visible_ink_pixels(&c))
            .max()
            .unwrap_or(0);
        assert_eq!(
            max_single_crop_ink, total_ink,
            "no single crop retained 100% of H-glyph in {color:?}"
        );
    }
    Ok(())
}

#[test]
fn deoverlap_preserves_cyrillic_diacritics_separated_by_single_white_row() -> Result<()> {
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let clip = Rect::new(0, 0, 96, 40)?;
    let orig_boxes = vec![Rect::new(0, 0, 80, 24)?, Rect::new(16, 16, 80, 24)?];
    let cases = [
        ("семён", 24.0_f32, 12_u32, 200_u8),
        ("май", 24.0_f32, 13_u32, 200_u8),
        ("Йод", 16.0_f32, 16_u32, 235_u8),
        ("Ёлка", 16.0_f32, 15_u32, 235_u8),
    ];
    for (word, px, y, shade) in cases {
        let mut word_only = RgbImageBuf::new(96, 40, [255, 255, 255])?;
        draw_text_clipped(
            &mut word_only,
            &font,
            20,
            y,
            word,
            TextStyle {
                px_size: px,
                clip,
                color: [shade, shade, shade],
            },
        );
        let word_ink = count_visible_ink_pixels(&word_only);
        assert!(word_ink > 50, "expected visible ink for {word:?}");

        let mut page = word_only.clone();
        page.fill_rect(Rect::new(18, 6, 30, 6)?, [15, 15, 15]);
        let mut boxes = orig_boxes.clone();
        deoverlap_vertical_boxes(&page, &mut boxes);
        assert_eq!(
            boxes, orig_boxes,
            "deoverlap split 1 px diacritic gap inside {word:?}"
        );
        let max_word_crop_ink = boxes
            .iter()
            .filter_map(|b| word_only.crop(*b).ok())
            .map(|c| count_visible_ink_pixels(&c))
            .max()
            .unwrap_or(0);
        assert_eq!(
            max_word_crop_ink, word_ink,
            "no single crop retained 100% of {word:?} including diacritics"
        );
    }
    Ok(())
}

#[test]
fn edge_row_rule_fringes_without_far_side_white_row_are_preserved() -> Result<()> {
    // 1. Top edge: RGB 219 at y=0, dark RGB 10 rule at y=1 -> no far-side row above y=0, so y=0 survives.
    let mut top_edge = RgbImageBuf::new(96, 40, [255, 255, 255])?;
    top_edge.fill_rect(Rect::new(0, 0, 96, 1)?, [219, 219, 219]);
    top_edge.fill_rect(Rect::new(0, 1, 96, 1)?, [10, 10, 10]);
    top_edge.fill_rect(Rect::new(12, 20, 25, 9)?, [15, 15, 15]);
    let cleaned_top = clean_ocr_line_crop(&top_edge);
    assert_eq!(count_dark_pixels(&cleaned_top), 25 * 9);
    assert_eq!(count_exact_color_pixels(&cleaned_top, [219, 219, 219]), 96);

    // 2. Bottom edge: dark RGB 10 rule at y=38, RGB 219 at y=39 -> no far-side row below y=39, so y=39 survives.
    let mut bot_edge = RgbImageBuf::new(96, 40, [255, 255, 255])?;
    bot_edge.fill_rect(Rect::new(12, 10, 25, 9)?, [15, 15, 15]);
    bot_edge.fill_rect(Rect::new(0, 38, 96, 1)?, [10, 10, 10]);
    bot_edge.fill_rect(Rect::new(0, 39, 96, 1)?, [219, 219, 219]);
    let cleaned_bot = clean_ocr_line_crop(&bot_edge);
    assert_eq!(count_dark_pixels(&cleaned_bot), 25 * 9);
    assert_eq!(count_exact_color_pixels(&cleaned_bot, [219, 219, 219]), 96);
    Ok(())
}
