//! Regression tests closing Sol 6.2 Max Wave 3 audit findings (items 6–10).

use crate::{
    Failure, Result,
    domain::{
        barcode::{BarcodeKind, BarcodeVerdict, decode_qr_gost_bytes},
        image_buf::{Rect, RgbImageBuf},
        ocr_post::{
            OcrBlockReason, OcrGateConfig, OcrVerdict, assemble_and_assess,
            normalize_ocr_digit_boundaries,
        },
        pdf_audit::PdfThreat,
        visual_vault::{
            RedactionRegion, apply_opaque_mask, coalesce_overlapping_rects, encode_regions,
            restore_regions,
        },
    },
    shell::{
        barcode_io::{encode_datamatrix_rgb, encode_qr_rgb, scan_barcodes},
        live_gate::reversible_visual_roundtrip,
        pdf_cdr::audit_cdr_pdf,
        w3_extras::write_audited_cdr_pdf,
        w3_metrics::{
            PostMaskLeaks, evaluate_post_mask_ocr, remove_stale_masked_artifact,
            write_masked_artifact,
        },
    },
};
use encoding_rs::WINDOWS_1251;
use lopdf::{Dictionary, Document, Object, Stream, xref::XrefType};

fn load_sans() -> Result<Vec<u8>> {
    std::fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
        .map_err(|_| Failure::Oracle)
}

#[test]
fn fail_closed_page_never_writes_and_removes_stale_masked_png() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("broxy-w3-failclosed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|_| Failure::Export)?;
    let stale = dir.join("blurred_scan_fail_closed-masked.png");
    std::fs::write(&stale, b"STALE_UNMASKED_PNG").map_err(|_| Failure::Export)?;

    let img = RgbImageBuf::new(64, 64, [255, 255, 255])?;
    write_masked_artifact(&dir, "blurred_scan_fail_closed", false, Some(&img))?;
    assert!(!stale.exists());

    write_masked_artifact(&dir, "verified_doc", true, Some(&img))?;
    assert!(dir.join("verified_doc-masked.png").exists());

    std::fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;
    Ok(())
}

#[test]
fn full_containment_unique_placeholders_and_multi_region_restore() -> Result<()> {
    let container = Rect::new(50, 100, 400, 200)?;
    let inside = Rect::new(60, 120, 300, 40)?;
    let sticking_out = Rect::new(60, 120, 420, 40)?;
    assert!(inside.is_contained_in(container));
    assert!(!sticking_out.is_contained_in(container));
    assert!(sticking_out.covered_by_ratio(container) > 0.5);

    let sans = load_sans()?;
    let mut img = RgbImageBuf::new(600, 300, [240, 240, 240])?;
    img.fill_rect(Rect::new(20, 20, 120, 40)?, [10, 20, 30]);
    img.fill_rect(Rect::new(20, 90, 120, 40)?, [30, 40, 50]);
    img.fill_rect(Rect::new(20, 160, 120, 40)?, [50, 60, 70]);

    let regions = vec![
        RedactionRegion {
            bbox: Rect::new(20, 20, 180, 44)?,
            placeholder: "@P1".to_owned(),
            original_text: "Иванов (@P2)".to_owned(),
        },
        RedactionRegion {
            bbox: Rect::new(20, 90, 180, 44)?,
            placeholder: "@P2".to_owned(),
            original_text: "Петров".to_owned(),
        },
        RedactionRegion {
            bbox: Rect::new(20, 160, 180, 44)?,
            placeholder: "@P10".to_owned(),
            original_text: "Сидоров".to_owned(),
        },
    ];
    let out = reversible_visual_roundtrip(
        &img,
        &regions,
        &sans,
        "Участники: @P1 / @P2 / @P10",
        "Участники: Иванов (@P2) / Петров / Сидоров",
    )?;
    assert!(out.byte_exact_image && out.exact_reply && out.vault_burned_clean);

    // Duplicate placeholders MUST fail closed at encode time.
    let dup_regions = vec![
        RedactionRegion {
            bbox: Rect::new(20, 20, 180, 44)?,
            placeholder: "@P1".to_owned(),
            original_text: "A".to_owned(),
        },
        RedactionRegion {
            bbox: Rect::new(20, 90, 180, 44)?,
            placeholder: "@P1".to_owned(),
            original_text: "B".to_owned(),
        },
    ];
    assert!(encode_regions(&img, &dup_regions).is_err());

    let encoded = encode_regions(&img, &regions)?;
    let mut masked = img.clone();
    apply_opaque_mask(&mut masked, &regions, &sans)?;
    let restored = restore_regions(&mut masked, &encoded, "@P1 / @P2")?;
    assert_eq!(&*restored, "Иванов (@P2) / Петров");
    Ok(())
}

#[test]
fn ocr_min_char_conf_blocks_corrupt_char_and_splits_latin_homoglyph_k() -> Result<()> {
    let line_box = Rect::new(10, 10, 300, 30)?;
    // Mean confidence is 0.98, but a single corrupted character has 0.03 -> MUST fail closed!
    let verdict = assemble_and_assess(
        vec![(line_box, "ИНН 9901234561".to_owned(), 0.98, 0.03)],
        120.0,
        OcrGateConfig::default(),
    );
    assert_eq!(
        verdict,
        OcrVerdict::FailClosed(OcrBlockReason::LowMinimumConfidence)
    );

    // Latin 'K' (U+004B) glued between digits and Cyrillic 'ПП' MUST split, preserving ST00012/I11.9/1С.
    let glued_latin_k = "ИНН9901234561KПП770101001";
    let fixed = normalize_ocr_digit_boundaries(glued_latin_k);
    assert_eq!(fixed, "ИНН 9901234561 KПП 770101001");
    assert_eq!(
        normalize_ocr_digit_boundaries("ST00012 I11.9 1С ABC123456DEF"),
        "ST00012 I11.9 1С ABC123456DEF"
    );
    Ok(())
}

#[test]
fn spatial_datamatrix_dedup_mixed_qr_segments_and_numeric_qr() -> Result<()> {
    // 1. Two spatially separated DataMatrix barcodes with IDENTICAL payload MUST yield 2 masks!
    let dm_payload = "0104607024720148215DUP\u{001D}91EE06";
    let dm = encode_datamatrix_rgb(dm_payload, 7, 20)?;
    let mut canvas = RgbImageBuf::new(900, 400, [255, 255, 255])?;
    canvas.blit(60, 80, &dm);
    canvas.blit(520, 80, &dm);
    let BarcodeVerdict::Clear(found_dm) = scan_barcodes(&canvas, &[])? else {
        return Err(Failure::Ocr);
    };
    assert_eq!(found_dm.len(), 2);

    // 2. Numeric-only QR MUST return exact digits, NOT raw QR codeword bytes!
    let num_qr = encode_qr_rgb("1234567890123456", "utf-8", 240)?;
    let mut num_canvas = RgbImageBuf::new(400, 400, [255, 255, 255])?;
    num_canvas.blit(80, 80, &num_qr);
    let BarcodeVerdict::Clear(found_num) = scan_barcodes(&num_canvas, &[])? else {
        return Err(Failure::Ocr);
    };
    let num_hit = found_num.first().ok_or(Failure::Ocr)?;
    assert_eq!(num_hit.decoded_text, "1234567890123456");

    // 3. Mixed Alphanumeric ("ST00012") + Byte segment preserves ST00012 header (UTF-8 & Win-1251 fallback).
    let dummy = Rect::new(0, 0, 100, 100)?;
    let utf8_tail = "|Name=ООО Смешанный|PayeeINN=7707083893";
    let mixed_ok =
        decode_qr_gost_bytes(utf8_tail.as_bytes(), &format!("ST00012{utf8_tail}"), dummy);
    assert_eq!(mixed_ok.kind, BarcodeKind::QrGostUtf8);
    assert!(
        mixed_ok
            .decoded_text
            .starts_with("ST00012|Name=ООО Смешанный")
    );

    let (cp1251_tail, _, _) = WINDOWS_1251.encode("|Name=ООО Запасной");
    let mixed_fb = decode_qr_gost_bytes(&cp1251_tail, "ST00012|Name=\u{FFFD}\u{FFFD}", dummy);
    assert_eq!(mixed_fb.kind, BarcodeKind::QrGostUtf8FallbackWin1251);
    assert_eq!(mixed_fb.decoded_text, "ST00012|Name=ООО Запасной");
    Ok(())
}

#[test]
fn pdf_audit_rejects_form_xobject_hidden_tr3_and_refuses_file_write() -> Result<()> {
    let mut doc = Document::with_version("1.4");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;

    let mut font_dict = Dictionary::new();
    font_dict.set("Type", Object::Name(b"Font".to_vec()));
    font_dict.set("Subtype", Object::Name(b"Type1".to_vec()));
    font_dict.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
    let font_id = doc.add_object(Object::Dictionary(font_dict));

    let mut fm_fonts = Dictionary::new();
    fm_fonts.set("F1", Object::Reference(font_id));
    let mut fm_res = Dictionary::new();
    fm_res.set("Font", Object::Dictionary(fm_fonts));

    let mut fm_dict = Dictionary::new();
    fm_dict.set("Type", Object::Name(b"XObject".to_vec()));
    fm_dict.set("Subtype", Object::Name(b"Form".to_vec()));
    fm_dict.set(
        "BBox",
        Object::Array(vec![0.into(), 0.into(), 200.into(), 200.into()]),
    );
    fm_dict.set("Resources", Object::Dictionary(fm_res));
    let fm_stream = b"BT /F1 12 Tf 3 Tr (SECRET_FORM_CANARY) Tj ET".to_vec();
    let fm_id = doc.add_object(Object::Stream(Stream::new(fm_dict, fm_stream)));

    let page_stream = b"q /Fm0 Do Q".to_vec();
    let content_id = doc.add_object(Object::Stream(Stream::new(Dictionary::new(), page_stream)));

    let mut xobj_res = Dictionary::new();
    xobj_res.set("Fm0", Object::Reference(fm_id));
    let mut page_res = Dictionary::new();
    page_res.set("XObject", Object::Dictionary(xobj_res));

    let pages_id = doc.new_object_id();
    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", Object::Reference(pages_id));
    page.set(
        "MediaBox",
        Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
    );
    page.set("Resources", Object::Dictionary(page_res));
    page.set("Contents", Object::Reference(content_id));
    let page_id = doc.add_object(Object::Dictionary(page));

    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Object::Array(vec![Object::Reference(page_id)]));
    pages.set("Count", Object::Integer(1));
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    let cat_id = doc.add_object(Object::Dictionary(catalog));
    doc.trailer.set("Root", Object::Reference(cat_id));

    let mut raw_pdf = Vec::new();
    doc.save_to(&mut raw_pdf).map_err(|_| Failure::Export)?;

    let post = audit_cdr_pdf(&raw_pdf, &["SECRET_FORM_CANARY"])?;
    assert!(!post.passed);
    assert!(post.structure.has(PdfThreat::FormXObject));
    assert!(post.structure.has(PdfThreat::FontResource));
    assert!(post.structure.has(PdfThreat::HiddenTextTr3));
    assert!(post.structure.text_operator_count >= 1);

    // Must refuse to write and must delete any pre-existing hostile-cdr-clean.pdf.
    let dir = std::env::temp_dir().join(format!("broxy-w3-pdf-refuse-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|_| Failure::Export)?;
    let clean_path = dir.join("hostile-cdr-clean.pdf");
    std::fs::write(&clean_path, b"OLD_PDF").map_err(|_| Failure::Export)?;
    assert!(write_audited_cdr_pdf(&dir, &raw_pdf, &post).is_err());
    assert!(!clean_path.exists());
    std::fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;
    Ok(())
}

#[test]
fn post_mask_ocr_fail_closed_is_unverified_and_clears_stale_file() -> Result<()> {
    let canaries = vec!["7707083893".to_owned()];
    let (hits, verified) = evaluate_post_mask_ocr(
        &OcrVerdict::FailClosed(OcrBlockReason::EmptyText),
        &canaries,
    );
    assert_eq!(hits, 0);
    assert!(!verified);
    let unverified = PostMaskLeaks {
        post_verified: verified,
        ..PostMaskLeaks::zero()
    };
    assert!(!unverified.is_verified());

    let clean_doc = assemble_and_assess(
        vec![(
            Rect::new(10, 10, 200, 30)?,
            "Счет оплачен".to_owned(),
            0.95,
            0.9,
        )],
        120.0,
        OcrGateConfig::default(),
    );
    let (ok_hits, ok_verified) = evaluate_post_mask_ocr(&clean_doc, &canaries);
    assert_eq!(ok_hits, 0);
    assert!(ok_verified);
    let verified_leaks = PostMaskLeaks {
        post_verified: ok_verified,
        ..PostMaskLeaks::zero()
    };
    assert!(verified_leaks.is_verified());

    let dir = std::env::temp_dir().join(format!("broxy-w3-early-stale-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|_| Failure::Export)?;
    let stale = dir.join("early_err_doc-masked.png");
    std::fs::write(&stale, b"STALE_BEFORE_ERROR").map_err(|_| Failure::Export)?;
    remove_stale_masked_artifact(&dir, "early_err_doc")?;
    assert!(!stale.exists());
    std::fs::remove_dir_all(&dir).map_err(|_| Failure::Export)?;
    Ok(())
}

#[test]
fn partial_overlap_83_percent_coalesces_and_restores_byte_exact() -> Result<()> {
    let sans = load_sans()?;
    let mut img = RgbImageBuf::new(400, 200, [245, 242, 238])?;
    for y in 0..200_u32 {
        for x in 0..400_u32 {
            let r = u8::try_from((x * 3 + y) % 256).unwrap_or(0);
            let g = u8::try_from((x + y * 5) % 256).unwrap_or(0);
            let b = u8::try_from((x * 7 + y * 2) % 256).unwrap_or(0);
            img.set_pixel(x, y, [r, g, b]);
        }
    }
    let r1 = Rect::new(40, 20, 120, 40)?;
    let r2 = Rect::new(20, 20, 120, 40)?;
    let overlap = r1.covered_by_ratio(r2);
    assert!((overlap - (5.0 / 6.0)).abs() < 1e-4);
    assert!(!r1.is_contained_in(r2) && !r2.is_contained_in(r1));

    let regions = vec![
        RedactionRegion {
            bbox: r1,
            placeholder: "@O1".to_owned(),
            original_text: "ООО Ромашка".to_owned(),
        },
        RedactionRegion {
            bbox: r2,
            placeholder: "@P1".to_owned(),
            original_text: "Иванов Иван".to_owned(),
        },
    ];
    let out = reversible_visual_roundtrip(
        &img,
        &regions,
        &sans,
        "Контрагент: @O1 / @P1",
        "Контрагент: ООО Ромашка / Иванов Иван",
    )?;
    assert!(out.byte_exact_image && out.exact_reply && out.vault_burned_clean);

    // Transitive overlap chain coalesces cleanly while disjoint rect remains separate.
    let chain = coalesce_overlapping_rects(&[
        Rect::new(10, 10, 50, 20)?,
        Rect::new(100, 10, 50, 20)?,
        Rect::new(50, 10, 60, 20)?,
        Rect::new(250, 10, 30, 20)?,
    ]);
    assert_eq!(
        chain,
        vec![Rect::new(10, 10, 140, 20)?, Rect::new(250, 10, 30, 20)?]
    );

    // Tampered (unmasked) image MUST still fail closed in restore_regions.
    let encoded = encode_regions(&img, &regions)?;
    let mut unmasked = img;
    assert!(restore_regions(&mut unmasked, &encoded, "@O1").is_err());
    Ok(())
}

#[test]
fn st00012_mixed_byte_and_numeric_segment_preserves_full_rxing_text() -> Result<()> {
    let dummy = Rect::new(0, 0, 100, 100)?;
    let ascii_mix = decode_qr_gost_bytes(b"ST00012|Sum=", "ST00012|Sum=123", dummy);
    assert_eq!(ascii_mix.kind, BarcodeKind::QrGostUtf8);
    assert_eq!(ascii_mix.decoded_text, "ST00012|Sum=123");

    let cyr_mix = decode_qr_gost_bytes(
        "ST00012|Name=ООО Тест|Sum=".as_bytes(),
        "ST00012|Name=ООО Тест|Sum=98765",
        dummy,
    );
    assert_eq!(cyr_mix.kind, BarcodeKind::QrGostUtf8);
    assert_eq!(cyr_mix.decoded_text, "ST00012|Name=ООО Тест|Sum=98765");

    let (cp1251_12, _, _) = WINDOWS_1251.encode("ST00012|Name=ООО Битый");
    let broken_12 = decode_qr_gost_bytes(&cp1251_12, "ST00012|Name=\u{FFFD}\u{FFFD}", dummy);
    assert_eq!(broken_12.kind, BarcodeKind::QrGostUtf8FallbackWin1251);
    assert_eq!(broken_12.decoded_text, "ST00012|Name=ООО Битый");

    let (cp1251_11, _, _) = WINDOWS_1251.encode("ST00011|Name=ООО Стандарт");
    let gost_11 = decode_qr_gost_bytes(&cp1251_11, "ST00011|Name=???", dummy);
    assert_eq!(gost_11.kind, BarcodeKind::QrGostWin1251);
    assert_eq!(gost_11.decoded_text, "ST00011|Name=ООО Стандарт");
    Ok(())
}

fn build_minimal_pdf_with_page_extras(
    page_stream: Vec<u8>,
    extra_page_entry: Option<(&str, Object)>,
) -> Result<Vec<u8>> {
    let mut doc = Document::with_version("1.4");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let content_id = doc.add_object(Object::Stream(Stream::new(Dictionary::new(), page_stream)));
    let pages_id = doc.new_object_id();
    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", Object::Reference(pages_id));
    page.set(
        "MediaBox",
        Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
    );
    page.set("Contents", Object::Reference(content_id));
    if let Some((key, val)) = extra_page_entry {
        page.set(key, val);
    }
    let page_id = doc.add_object(Object::Dictionary(page));
    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Object::Array(vec![Object::Reference(page_id)]));
    pages.set("Count", Object::Integer(1));
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    let cat_id = doc.add_object(Object::Dictionary(catalog));
    doc.trailer.set("Root", Object::Reference(cat_id));
    let mut raw_pdf = Vec::new();
    doc.save_to(&mut raw_pdf).map_err(|_| Failure::Export)?;
    Ok(raw_pdf)
}

#[test]
fn pdf_audit_fails_closed_on_depth_gt_16_and_bt_et_text_ops() -> Result<()> {
    // 1. Nested dictionary depth 20 (> 16) MUST fail closed with DepthLimitExceeded.
    let mut nested = Object::Integer(1);
    for _ in 0..20 {
        let mut d = Dictionary::new();
        d.set("Inner", nested);
        nested = Object::Dictionary(d);
    }
    let deep_pdf = build_minimal_pdf_with_page_extras(b"q Q".to_vec(), Some(("Deep", nested)))?;
    let deep_audit = audit_cdr_pdf(&deep_pdf, &[])?;
    assert!(!deep_audit.passed);
    assert!(deep_audit.structure.has(PdfThreat::DepthLimitExceeded));

    // 2. Content stream with BT / ET (even with zero Tj/TJ) MUST fail closed.
    let bt_pdf = build_minimal_pdf_with_page_extras(b"BT ET".to_vec(), None)?;
    let bt_audit = audit_cdr_pdf(&bt_pdf, &[])?;
    assert!(!bt_audit.passed);
    assert_eq!(bt_audit.structure.text_operator_count, 2);
    Ok(())
}
