//! Offline Wave 3 unit & integration tests (Parts A–E domain + pure-Rust barcode/EXIF/PDF CDR).

mod audit_fixes;
mod axis_d_units;
mod dense_form_clean;
mod ocr_profile;
mod sol62_axis_d_audit;
mod stage2_units;
mod track1b_cleanup;
mod track_u3_verify;

use crate::{
    Failure, Result,
    domain::{
        barcode::{
            BarcodeKind, BarcodeVerdict, decode_datamatrix_payload, decode_qr_gost_bytes,
            detect_unreadable_qr_patterns,
        },
        image_buf::{LetterboxMeta, Rect, RgbImageBuf},
        num::{f32_ceil_clamped, f32_floor_clamped, f32_round_clamped, u32_to_f32},
        ocr_post::{
            OcrBlockReason, OcrGateConfig, OcrVerdict, assemble_and_assess, ctc_greedy_decode,
            map_span_to_rects, normalize_ocr_digit_boundaries, parse_paddle_dict,
        },
        pdf_audit::{PdfThreat, count_subslice},
        synth_docs::{FontPack, build_clean_public_doc, build_invoice_doc, build_medical_doc},
        vision_post::{
            VisualPiiKind, YunetHead, detect_residual_graphics, rf_detr_decode, yunet_decode,
        },
        visual_vault::{RedactionRegion, apply_opaque_mask, encode_regions, restore_regions},
    },
    shell::{
        barcode_io::{encode_datamatrix_rgb, encode_qr_rgb, scan_barcodes},
        live_gate::reversible_visual_roundtrip,
        pdf_cdr::{audit_cdr_pdf, build_image_only_pdf, inspect_pdf, rasterize_pdf},
        pdf_hostile::{HostilePdfSpec, build_hostile_cyrillic_pdf},
        raster_clean::{inject_synthetic_exif_and_xmp_jpeg, sanitize_raster_to_png},
    },
};
use encoding_rs::{KOI8_R, WINDOWS_1251};

fn load_system_fonts() -> Result<FontPack> {
    let sans = std::fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
        .map_err(|_| Failure::Oracle)?;
    let serif = std::fs::read("/usr/share/fonts/truetype/LiberationSerif-Regular.ttf")
        .map_err(|_| Failure::Oracle)?;
    let mono_bold = std::fs::read("/usr/share/fonts/truetype/LiberationMono-Bold.ttf")
        .map_err(|_| Failure::Oracle)?;
    Ok(FontPack {
        sans,
        serif,
        mono_bold,
    })
}

#[test]
fn num_conversions_handle_edges_without_as_casts() {
    assert_eq!(f32_floor_clamped(f32::NAN, 100), 0);
    assert_eq!(f32_floor_clamped(f32::NEG_INFINITY, 100), 0);
    assert_eq!(f32_floor_clamped(-5.5, 100), 0);
    assert_eq!(f32_floor_clamped(0.0, 100), 0);
    assert_eq!(f32_floor_clamped(0.999, 100), 0);
    assert_eq!(f32_floor_clamped(1.0, 100), 1);
    assert_eq!(f32_floor_clamped(640.7, 1000), 640);
    assert_eq!(f32_floor_clamped(1.0e20, 65535), 65535);
    assert_eq!(f32_round_clamped(42.4, 100), 42);
    assert_eq!(f32_round_clamped(42.6, 100), 43);
    assert_eq!(f32_ceil_clamped(42.1, 100), 43);
    assert!((u32_to_f32(1400) - 1400.0).abs() < 1e-4);
}

#[test]
fn paddle_dict_ctc_decode_fail_closed_and_span_mapping() -> Result<()> {
    let yml = "PostProcess:\n  use_space_char: true\n  character_dict:\n  - '0'\n  - '1'\n  - ''''\n  - А\n  - Б\n  - В\n  - Г\n  - Д\n  - Е\n  - Ж\n";
    let vocab = parse_paddle_dict(yml)?;
    assert_eq!(vocab.first().map(String::as_str), Some(""));
    assert_eq!(vocab.get(3).map(String::as_str), Some("'"));
    assert_eq!(vocab.get(4).map(String::as_str), Some("А"));
    assert_eq!(vocab.last().map(String::as_str), Some(" "));

    let classes = vocab.len();
    // Sequence: [А(4), А(4), blank(0), Б(5), space(11), 0(1)]
    let steps = 6;
    let mut probs = vec![0.0_f32; steps * classes];
    for (t, idx) in [4, 4, 0, 5, 11, 1].into_iter().enumerate() {
        if let Some(slot) = probs.get_mut(t * classes + idx) {
            *slot = 0.99;
        }
        if let Some(other) = probs.get_mut(t * classes + ((idx + 1) % classes)) {
            *other = 0.01;
        }
    }
    let (decoded, mean_c, min_c) = ctc_greedy_decode(&probs, steps, classes, &vocab)?;
    assert_eq!(decoded, "АБ 0");
    assert!(mean_c > 0.95 && min_c > 0.95);

    let line_box = Rect::new(100, 200, 400, 32)?;
    let ok = assemble_and_assess(
        vec![(line_box, "ИНН 9901234567".to_owned(), 0.95, 0.91)],
        120.0,
        OcrGateConfig::default(),
    );
    let OcrVerdict::Readable(doc) = ok else {
        return Err(Failure::Ocr);
    };
    let pos = doc.full_text.find("9901234567").ok_or(Failure::Ocr)?;
    let mapped = map_span_to_rects(&doc, pos, pos + 10);
    let first_rect = mapped.first().copied().ok_or(Failure::Ocr)?;
    assert_eq!(mapped.len(), 1);
    assert!(first_rect.x > line_box.x && first_rect.right() <= line_box.right());

    // Fail-closed checks: blurry sharpness and low confidence both block.
    assert!(matches!(
        assemble_and_assess(
            vec![(line_box, "ИНН 9901234567".to_owned(), 0.95, 0.91)],
            5.0,
            OcrGateConfig::default()
        ),
        OcrVerdict::FailClosed(OcrBlockReason::LowSharpness)
    ));
    assert!(matches!(
        assemble_and_assess(
            vec![(line_box, "ИНН 9901234567".to_owned(), 0.42, 0.25)],
            120.0,
            OcrGateConfig::default()
        ),
        OcrVerdict::FailClosed(OcrBlockReason::LowMedianConfidence)
    ));
    // Defect-family test: CTC dropped spaces between Cyrillic and >=3 digits restore Gate 1 hits.
    let fixed_ks = normalize_ocr_digit_boundaries("к/с30101810600000000999");
    assert_eq!(fixed_ks, "к/с 30101810600000000999");
    assert_eq!(broxy_ru_pii::scan_ru_pii(&fixed_ks).len(), 1);
    let fixed_inn = normalize_ocr_digit_boundaries("ИНН9901234561КПП770101001");
    assert_eq!(fixed_inn, "ИНН 9901234561 КПП 770101001");
    assert_eq!(broxy_ru_pii::scan_ru_pii(&fixed_inn).len(), 2);
    assert_eq!(
        normalize_ocr_digit_boundaries("Счет 1С I11.9 ST00012 027/у"),
        "Счет 1С I11.9 ST00012 027/у"
    );
    Ok(())
}

#[test]
fn gost_qr_encodings_datamatrix_and_corrupt_qr_fail_closed() -> Result<()> {
    let dummy = Rect::new(10, 10, 100, 100)?;
    let cp1251_src = "ST00011|Name=ООО Тест|PayeeINN=9901234561";
    let (cp1251_bytes, _, _) = WINDOWS_1251.encode(cp1251_src);
    let r1 = decode_qr_gost_bytes(&cp1251_bytes, "", dummy);
    assert_eq!(r1.kind, BarcodeKind::QrGostWin1251);
    assert!(r1.decoded_text.contains("ООО Тест"));
    assert!(r1.guard_text.contains("Получатель: ООО Тест"));

    // ST00012 with corrupted UTF-8 bytes falls back defensively to Windows-1251.
    let (broken_st12, _, _) = WINDOWS_1251.encode("ST00012|Name=ООО Запасной");
    let r2 = decode_qr_gost_bytes(&broken_st12, "", dummy);
    assert_eq!(r2.kind, BarcodeKind::QrGostUtf8FallbackWin1251);
    assert!(r2.decoded_text.contains("ООО Запасной"));

    // ST00013 KOI8-R.
    let (koi_bytes, _, _) = KOI8_R.encode("ST00013|Name=ООО Кои8");
    let r3 = decode_qr_gost_bytes(&koi_bytes, "", dummy);
    assert_eq!(r3.kind, BarcodeKind::QrGostKoi8R);
    assert!(r3.decoded_text.contains("ООО Кои8"));

    // DataMatrix GS1 / Honest SIGN.
    let dm = decode_datamatrix_payload("0104607024720148215ABC\u{001D}91EE06", dummy);
    assert_eq!(dm.kind, BarcodeKind::DataMatrixGs1);
    assert!(dm.decoded_text.contains("91EE06"));

    // Live rxing encode + decode roundtrip for both GOST QR and DataMatrix.
    let qr_img = encode_qr_rgb("ST00012|Name=ООО Синтез|PayeeINN=7707083893", "utf-8", 280)?;
    let dm_img = encode_datamatrix_rgb("0104607024720148215XYZ\u{001D}91EE06", 7, 20)?;
    let mut canvas = RgbImageBuf::new(800, 500, [255, 255, 255])?;
    canvas.blit(40, 60, &qr_img);
    canvas.blit(440, 120, &dm_img);
    let BarcodeVerdict::Clear(found) = scan_barcodes(&canvas, &[])? else {
        return Err(Failure::Ocr);
    };
    assert!(found.iter().any(|b| b.kind == BarcodeKind::QrGostUtf8));
    assert!(found.iter().any(|b| b.kind == BarcodeKind::DataMatrixGs1));

    // Corrupt QR with intact finder patterns triggers fail-closed unreadable-pattern guard.
    let mut broken = qr_img;
    broken.fill_rect(Rect::new(70, 70, 140, 140)?, [255, 255, 255]);
    assert!(!detect_unreadable_qr_patterns(&broken, &[], &[]).is_empty());
    assert!(matches!(
        scan_barcodes(&broken, &[])?,
        BarcodeVerdict::FailClosedCorruptPattern { .. }
    ));
    Ok(())
}

#[test]
fn vision_post_yunet_rf_detr_and_residual_guard() -> Result<()> {
    // YuNet decode sanity with one strong stride-32 face activation at cell (5, 5).
    let mut cls = vec![0.0_f32; 400];
    let mut obj = vec![0.0_f32; 400];
    let mut bbox = vec![0.0_f32; 400 * 4];
    let idx = 5 * 20 + 5;
    if let Some(slot) = cls.get_mut(idx) {
        *slot = 0.95;
    }
    if let Some(slot) = obj.get_mut(idx) {
        *slot = 0.95;
    }
    if let Some(slot) = bbox.get_mut(idx * 4..idx * 4 + 4) {
        slot.copy_from_slice(&[0.5, 0.5, 1.5, 1.8]);
    }
    let meta = LetterboxMeta {
        orig_w: 1000,
        orig_h: 1000,
        scale: 0.64,
    };
    let faces = yunet_decode(
        &[YunetHead {
            stride: 32,
            cls,
            obj,
            bbox,
        }],
        meta,
        0.5,
        0.3,
    );
    let first_face = faces.first().copied().ok_or(Failure::Ocr)?;
    assert_eq!(faces.len(), 1);
    assert_eq!(first_face.kind, VisualPiiKind::Face);

    // RF-DETR decode: id=1 stamp, id=4 signature, id=2 checkbox ignored.
    let dets = [
        0.5, 0.5, 0.2, 0.2, 0.7, 0.8, 0.25, 0.1, 0.2, 0.2, 0.05, 0.05,
    ];
    let labels = [
        -5.0, 4.0, -5.0, -5.0, -5.0, // stamp
        -5.0, -5.0, -5.0, -5.0, 3.5, // signature
        -5.0, -5.0, 5.0, -5.0, -5.0, // checkbox (ignored)
    ];
    let found = rf_detr_decode(&dets, &labels, 3, 1000, 1400, 0.5);
    assert_eq!(found.len(), 2);
    assert!(found.iter().any(|d| d.kind == VisualPiiKind::Stamp));
    assert!(found.iter().any(|d| d.kind == VisualPiiKind::Signature));

    // Residual guard catches blue wet stamp & signature on medical doc, 0 on clean wiped page.
    let fonts = load_system_fonts()?;
    let med = build_medical_doc(&fonts)?;
    let text_band = vec![Rect::new(40, 60, 920, 450)?];
    let med_hits = detect_residual_graphics(&med.image, &text_band)?;
    assert!(med_hits.len() >= 2);
    assert!(med_hits.iter().any(|d| d.kind == VisualPiiKind::Stamp));

    let clean = build_clean_public_doc(&fonts)?;
    let clean_band = vec![Rect::new(40, 60, 920, 520)?];
    assert!(detect_residual_graphics(&clean.image, &clean_band)?.is_empty());
    Ok(())
}

#[test]
fn reversible_visual_vault_mlock_and_corruption_rejected() -> Result<()> {
    let fonts = load_system_fonts()?;
    let invoice = build_invoice_doc(&fonts)?;
    let req_box = invoice.requisites_block.ok_or(Failure::Oracle)?;
    let req_txt = invoice.requisites_text.clone().ok_or(Failure::Oracle)?;
    let regions = vec![RedactionRegion {
        bbox: req_box,
        placeholder: "$реквизиты_компании_1 (@O1)".to_owned(),
        original_text: req_txt.clone(),
    }];

    let out = reversible_visual_roundtrip(
        &invoice.image,
        &regions,
        &fonts.sans,
        "Ответ по $реквизиты_компании_1 (@O1)",
        &format!("Ответ по {req_txt}"),
    )?;
    assert!(out.byte_exact_image && out.exact_reply && out.vault_burned_clean);
    assert_eq!(out.mlocked_entries, 1);

    // Corrupted vault record or tampered masked image must fail closed.
    let bytes = encode_regions(&invoice.image, &regions)?;
    let mut masked = invoice.image.clone();
    apply_opaque_mask(&mut masked, &regions, &fonts.sans)?;
    let truncated = bytes.get(..12).ok_or(Failure::Restore)?;
    assert!(restore_regions(&mut masked, truncated, "x").is_err());

    let mut tampered = invoice.image.clone();
    assert!(restore_regions(&mut tampered, &bytes, "x").is_err());
    Ok(())
}

#[test]
fn raster_exif_xmp_and_hostile_pdf_cdr_zero_leaks() -> Result<()> {
    let fonts = load_system_fonts()?;
    let invoice = build_invoice_doc(&fonts)?;

    // Part D.1: Raster EXIF + XMP detection & pixel-only strip.
    let exif_canary = "CANARY_EXIF_UNIT_918273";
    let dirty = inject_synthetic_exif_and_xmp_jpeg(&invoice.image, exif_canary)?;
    let (_rgb, clean_png, before, after) = sanitize_raster_to_png(&dirty)?;
    assert!(before.exif_field_count >= 1 && before.has_xmp && before.jpeg_app_markers >= 2);
    assert!(after.is_clean());
    assert_eq!(count_subslice(&clean_png, exif_canary.as_bytes()), 0);

    // Part D.2: Hostile Cyrillic PDF -> inspect -> hayro raster -> rebuild image-only -> post-audit.
    let canaries = [
        "CANARY_TR3_UNIT_111",
        "CANARY_INFO_UNIT_222",
        "CANARY_ANNOT_UNIT_333",
        "CANARY_EMBED_UNIT_444",
        "CANARY_XMP_UNIT_555",
    ];
    let hostile = build_hostile_cyrillic_pdf(&HostilePdfSpec {
        ttf_bytes: fonts.sans.clone(),
        visible_lines: vec!["СЧЕТ ТЕСТ 1С № 100".to_owned(), "ИНН 9901234561".to_owned()],
        hidden_tr3_canary: canaries[0].to_owned(),
        info_canary: canaries[1].to_owned(),
        annot_canary: canaries[2].to_owned(),
        embed_canary: canaries[3].to_owned(),
        xmp_canary: canaries[4].to_owned(),
    })?;
    let pre = inspect_pdf(&hostile)?;
    assert!(
        pre.has(PdfThreat::Info)
            && pre.has(PdfThreat::Metadata)
            && pre.has(PdfThreat::Annots)
            && pre.has(PdfThreat::EmbeddedFiles)
            && pre.has(PdfThreat::HiddenTextTr3)
            && pre.text_operator_count >= 3
    );

    let pages = rasterize_pdf(&hostile, 1.5)?;
    let first_page = pages.first().ok_or(Failure::Ocr)?;
    assert_eq!(pages.len(), 1);
    // Confirm hayro rendered actual dark Cyrillic ink pixels onto white background.
    let dark_pixels = first_page.to_luma().iter().filter(|&&v| v < 200).count();
    assert!(dark_pixels > 500);

    let cdr_pdf = build_image_only_pdf(&pages)?;
    let post = audit_cdr_pdf(&cdr_pdf, &canaries)?;
    assert!(post.passed);
    assert_eq!(post.canary_hits, 0);
    assert_eq!(post.structure.text_operator_count, 0);
    assert_eq!(post.structure.startxref_count, 1);
    assert_eq!(post.structure.eof_count, 1);
    Ok(())
}
