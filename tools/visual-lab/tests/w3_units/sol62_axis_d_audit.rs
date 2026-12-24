//! Regression tests closing all 5 Sol 6.2 XHigh Track 3 (Axis D) audit findings (2 P0 + 3 P1).

use crate::{
    Failure, Result,
    domain::{
        barcode::detect_unreadable_qr_patterns,
        deskew::{DeskewTransform, rotate_cw_bilinear},
        illumination::{normalize_illumination_if_needed, suppress_chromatic_stamps_for_ocr},
        image_buf::{Rect, RgbImageBuf},
        ocr_post::OcrLine,
        pdf_audit::PdfThreat,
        residual_guard::{
            detect_residual_graphics, is_chromatic_stamp_dropout_pixel, is_residual_colored_ink,
        },
        visual_vault::{TextStyle, draw_text_clipped},
    },
    shell::{
        barcode_io::encode_qr_rgb,
        live_gate::GuardedLineOutcome,
        ocr_orient::has_pre_illumination_corrupt_qr,
        pdf_cdr::{audit_cdr_pdf, audit_cdr_pdf_pages, inspect_pdf},
        visual_pipeline::{VisualAliasCounters, build_line_regions_and_aliases},
    },
};
use ab_glyph::FontRef;
use lopdf::{Dictionary, Document, Object, Stream, xref::XrefType};
use std::collections::BTreeSet;

fn load_sans() -> Result<Vec<u8>> {
    std::fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
        .map_err(|_| Failure::Oracle)
}

/// P0 #1: Gate-2 fail-closed blocked lines MUST be opaquely masked (`[BLOCKED_n]`) and NEVER
/// emitted into reversible `aliases` (same guarantee as irreversible `contains_secret` lines).
#[test]
fn p0_gate2_blocked_lines_never_enter_reversible_aliases() -> Result<()> {
    let mk_line = |y: u32, text: &str| -> Result<OcrLine> {
        Ok(OcrLine {
            bbox: Rect::new(40, y, 420, 30)?,
            text: text.to_owned(),
            mean_conf: 0.99,
            min_conf: 0.96,
            byte_start: 0,
            byte_end: text.len(),
        })
    };
    let lines = vec![
        mk_line(80, "Поставщик: ООО «Закрытая Компания»")?,
        mk_line(140, "ИНН 9901234561 КПП 770101001")?,
        mk_line(200, &format!("{}EN={}-secret-9999999999", "TOK", "sk"))?,
    ];
    let outcomes = vec![
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: true,
            contains_secret: false,
            entity_tags: Vec::new(),
        },
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: false,
            contains_secret: false,
            entity_tags: vec!["ИНН-ЮЛ".to_owned()],
        },
        GuardedLineOutcome {
            redacted: true,
            blocked_fail_closed: false,
            contains_secret: true,
            entity_tags: Vec::new(),
        },
    ];
    let mut counters =
        VisualAliasCounters::with_epoch([0x42, 0x9f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let mut aliases = Vec::new();
    let (regions, needles) =
        build_line_regions_and_aliases(&lines, &outcomes, 3, &mut aliases, &mut counters);

    assert_eq!(regions.len(), 3);
    assert_eq!(
        regions.first().map(|r| r.placeholder.as_str()),
        Some("[BLOCKED_1]")
    );
    assert_eq!(
        regions.get(1).map(|r| r.placeholder.as_str()),
        Some("[V429f001122334455_1]")
    );
    assert_eq!(
        regions.get(2).map(|r| r.placeholder.as_str()),
        Some("[SECRET_1]")
    );
    // ONLY the reversible non-blocked, non-secret INN line enters `aliases`.
    assert_eq!(aliases.len(), 1);
    assert_eq!(
        aliases.first().map(|a| a.placeholder.as_str()),
        Some("[V429f001122334455_1]")
    );
    assert!(
        aliases
            .iter()
            .all(|a| !a.original.contains("Закрытая Компания") && !a.original.contains("sk-secret"))
    );
    assert!(needles.iter().any(|n| n.contains("Закрытая Компания")));
    Ok(())
}

/// P0 #2: Zero dead zone between chromatic OCR dropout and `residual_guard`.
/// Sol's exact counterexample `RGB(200, 200, 255)` MUST NOT be dropped out before OCR, and any
/// pixel that IS dropped out MUST satisfy `is_residual_colored_ink` and be masked by `residual_guard`.
#[test]
fn p0_chromatic_dropout_strict_subset_of_residual_guard_no_dead_zone() -> Result<()> {
    // 1. Exhaustive stepped RGB lattice + exact boundary points.
    for r in (0_u16..=255).step_by(5) {
        for g in (0_u16..=255).step_by(5) {
            for b in (0_u16..=255).step_by(5) {
                let rgb = [
                    u8::try_from(r).unwrap_or(255),
                    u8::try_from(g).unwrap_or(255),
                    u8::try_from(b).unwrap_or(255),
                ];
                if is_chromatic_stamp_dropout_pixel(rgb) {
                    assert!(
                        is_residual_colored_ink(rgb),
                        "dead-zone pixel {rgb:?} dropped out of OCR without residual_guard coverage"
                    );
                }
            }
        }
    }
    assert!(!is_residual_colored_ink([200, 200, 255]));
    assert!(!is_chromatic_stamp_dropout_pixel([200, 200, 255]));
    assert!(is_residual_colored_ink([199, 199, 255]));
    assert!(is_chromatic_stamp_dropout_pixel([199, 199, 255]));

    // 2. Rendered Cyrillic text line in RGB(200, 200, 255): MUST NOT disappear from OCR copy!
    let ttf = load_sans()?;
    let font = FontRef::try_from_slice(&ttf).map_err(|_| Failure::Oracle)?;
    let mut pastel = RgbImageBuf::new(600, 120, [255, 255, 255])?;
    draw_text_clipped(
        &mut pastel,
        &font,
        30,
        40,
        "ИНН 9901234561 СЕКРЕТ",
        TextStyle {
            px_size: 30.0,
            clip: Rect::new(0, 0, 600, 120)?,
            color: [200, 200, 255],
        },
    );
    let (after_pastel, suppressed_pastel) = suppress_chromatic_stamps_for_ocr(&pastel);
    assert_eq!(suppressed_pastel, 0);
    assert_eq!(after_pastel, pastel);

    // 3. Rendered Cyrillic text line in RGB(170, 170, 255): suppressed before OCR, AND guaranteed
    //    caught by `detect_residual_graphics` on the intact candidate!
    let mut colored = RgbImageBuf::new(600, 120, [255, 255, 255])?;
    draw_text_clipped(
        &mut colored,
        &font,
        30,
        40,
        "ИНН 9901234561 СЕКРЕТ",
        TextStyle {
            px_size: 30.0,
            clip: Rect::new(0, 0, 600, 120)?,
            color: [170, 170, 255],
        },
    );
    let (_, suppressed_col) = suppress_chromatic_stamps_for_ocr(&colored);
    assert!(suppressed_col > 100);
    let residual = detect_residual_graphics(&colored, &[])?;
    assert!(
        !residual.is_empty(),
        "colored text suppressed before OCR was missed by residual_guard!"
    );
    Ok(())
}

/// P1 #3: Reachable `/Root -> /Pages -> /Kids` counting rejects orphan `/Type /Page` dicts,
/// indirect reference cycles/depth > 16, and corrupted/undecodable streams (`StreamDecodeError`).
#[test]
fn p1_pdf_audit_rejects_orphan_page_indirect_cycle_and_corrupt_stream() -> Result<()> {
    // 1. Orphan `/Type /Page` object unreachable from `/Root -> /Pages -> /Kids`.
    let orphan_pdf = build_pdf_with_orphan_page()?;
    let orphan_rep = inspect_pdf(&orphan_pdf)?;
    assert_eq!(orphan_rep.page_count, 1);
    assert!(orphan_rep.has(PdfThreat::PageCountMismatch));
    let orphan_audit = audit_cdr_pdf_pages(&orphan_pdf, 1, &[])?;
    assert!(!orphan_audit.passed);

    // 2. Indirect reference cycle (obj A -> obj B -> obj A) MUST mark `CycleDetected`.
    let cycle_pdf = build_pdf_with_indirect_cycle()?;
    let cycle_audit = audit_cdr_pdf(&cycle_pdf, &[])?;
    assert!(!cycle_audit.passed);
    assert!(cycle_audit.structure.has(PdfThreat::CycleDetected));

    // 3. Indirect reference depth chain > 16 MUST mark `DepthLimitExceeded`.
    let deep_ref_pdf = build_pdf_with_indirect_depth_20()?;
    let deep_audit = audit_cdr_pdf(&deep_ref_pdf, &[])?;
    assert!(!deep_audit.passed);
    assert!(deep_audit.structure.has(PdfThreat::DepthLimitExceeded));

    // 4. Corrupt `/Filter /FlateDecode` stream AND malformed content stream MUST fail closed.
    let corrupt_stream_pdf = build_pdf_with_corrupt_flate_stream()?;
    let corrupt_audit = audit_cdr_pdf(&corrupt_stream_pdf, &[])?;
    assert!(!corrupt_audit.passed);
    assert!(corrupt_audit.structure.has(PdfThreat::StreamDecodeError));

    let bad_ops_pdf = build_pdf_with_malformed_content_stream()?;
    let bad_ops_audit = audit_cdr_pdf(&bad_ops_pdf, &[])?;
    assert!(!bad_ops_audit.passed);
    assert!(bad_ops_audit.structure.has(PdfThreat::StreamDecodeError));

    // 5. A `/Contents` stream disguised with `/Subtype /Image` MUST STILL be decoded and flagged.
    let disguised_pdf = build_pdf_with_image_subtype_contents_stream()?;
    let disguised_audit = audit_cdr_pdf(&disguised_pdf, &[])?;
    assert!(!disguised_audit.passed);
    assert!(
        disguised_audit.structure.text_operator_count >= 2
            || disguised_audit.structure.has(PdfThreat::StreamDecodeError)
    );
    Ok(())
}

/// P1 #4a: Rotated canvas overflow (`> 8192`) MUST return `Err(Failure::CanvasOverflow)` fail-closed.
/// P1 #4b: Pre-illumination corrupt QR guard catches dim corrupt QR (`luma 90 -> 149` after lift).
#[test]
fn p1_canvas_overflow_fails_closed_and_pre_illum_corrupt_qr_caught() -> Result<()> {
    // 4a: 8192 x 800 rotated 10° CW needs width ~8206 > 8192 -> fail-closed `CanvasOverflow`.
    let huge = RgbImageBuf::new(8192, 800, [255, 255, 255])?;
    let err = rotate_cw_bilinear(&huge, 10.0, [255, 255, 255], true);
    assert_eq!(err.err(), Some(Failure::CanvasOverflow));

    // 4b: Corrupt QR with dark modules at luma 90 on dim paper at luma 160.
    // Illumination normalization lifts 90 * 264 / 160 = 148.5 (>= 128) so post-illum finder check
    // misses it, while `has_pre_illumination_corrupt_qr` catches it fail-closed on the original frame!
    let mut qr = encode_qr_rgb("ST00012|Name=ООО Тест|PayeeINN=9901234561", "utf-8", 280)?;
    // Damage center so QR cannot decode while finder squares stay intact.
    qr.fill_rect(Rect::new(75, 75, 130, 130)?, [255, 255, 255]);
    // Remap black -> 90 and white -> 160 (dim low-contrast photo).
    for px in qr.data.as_chunks_mut::<3>().0 {
        let v = if px[0] < 128 { 90_u8 } else { 160_u8 };
        *px = [v, v, v];
    }
    let mut page = RgbImageBuf::new(600, 600, [160, 160, 160])?;
    page.blit(160, 160, &qr);

    // Confirm original frame has detectable corrupt QR finder.
    assert!(!detect_unreadable_qr_patterns(&page, &[], &[]).is_empty());

    // After illumination normalization, luma 90 -> ~149 >= 128 hides it from post-illum detector!
    let (norm, _, applied) = normalize_illumination_if_needed(&page)?;
    assert!(applied);
    assert!(detect_unreadable_qr_patterns(&norm, &[], &[]).is_empty());

    // Our pre-illumination guard MUST catch it fail-closed!
    assert!(has_pre_illumination_corrupt_qr(
        &page,
        &[],
        &[],
        DeskewTransform::identity(page.width, page.height),
    ));
    Ok(())
}

/// P1 #5: Visual alias uniqueness survives daemon restarts via OS CSPRNG 64-bit (16-hex) epoch prefix.
#[test]
fn p1_visual_alias_epoch_survives_daemon_restarts() -> Result<()> {
    let outcome = GuardedLineOutcome {
        redacted: true,
        blocked_fail_closed: false,
        contains_secret: false,
        entity_tags: vec!["ИНН-ЮЛ".to_owned()],
    };
    let mut d1 = VisualAliasCounters::with_epoch([0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81]);
    let mut d2 = VisualAliasCounters::with_epoch([0x9c, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69]);
    let (t1, _) = d1.next_visual_alias(&outcome);
    let (t2, _) = d2.next_visual_alias(&outcome);
    assert_eq!(t1, "[V1a2b3c4d5e6f7081_1]");
    assert_eq!(t2, "[V9c0f1e2d3c4b5a69_1]");
    assert_ne!(t1, t2);

    // Verify `broxy_proxy::restore_visual_aliases` handles both restart-isolated tags cleanly.
    let restored = broxy_proxy::restore_visual_aliases(
        "Сессия: [V1a2b3c4d5e6f7081_1] и [V9c0f1e2d3c4b5a69_1]",
        &[
            (t1.as_str(), "ИНН 9901234561"),
            (t2.as_str(), "ИНН 7707083893"),
        ],
    );
    assert_eq!(restored, "Сессия: ИНН 9901234561 и ИНН 7707083893");

    // Verify OS CSPRNG 64-bit epoch generator produces strictly unique 16-hex epochs across 4 instances.
    let mut epochs = BTreeSet::new();
    for _ in 0..4 {
        let mut c = VisualAliasCounters::from_os_random()?;
        assert_eq!(c.epoch_hex().len(), 16);
        assert!(c.epoch_hex().chars().all(|ch| ch.is_ascii_hexdigit()));
        let (tag, _) = c.next_visual_alias(&outcome);
        assert!(tag.starts_with("[V") && tag.ends_with("_1]"));
        epochs.insert(c.epoch_hex().to_owned());
    }
    assert_eq!(
        epochs.len(),
        4,
        "64-bit OS random epochs unexpectedly collided across 4 fresh daemon instances"
    );
    Ok(())
}

fn build_base_single_page_doc() -> (Document, lopdf::ObjectId, lopdf::ObjectId) {
    let mut doc = Document::with_version("1.4");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let content_id = doc.add_object(Object::Stream(Stream::new(
        Dictionary::new(),
        b"q Q".to_vec(),
    )));
    let pages_id = doc.new_object_id();
    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", Object::Reference(pages_id));
    page.set(
        "MediaBox",
        Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
    );
    page.set("Contents", Object::Reference(content_id));
    let page_id = doc.add_object(Object::Dictionary(page));
    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Object::Array(vec![Object::Reference(page_id)]));
    pages.set("Count", Object::Integer(1));
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let mut cat = Dictionary::new();
    cat.set("Type", Object::Name(b"Catalog".to_vec()));
    cat.set("Pages", Object::Reference(pages_id));
    let cat_id = doc.add_object(Object::Dictionary(cat));
    doc.trailer.set("Root", Object::Reference(cat_id));
    (doc, pages_id, page_id)
}

fn save_doc(doc: &mut Document) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|_| Failure::Export)?;
    Ok(out)
}

fn build_pdf_with_orphan_page() -> Result<Vec<u8>> {
    let (mut doc, pages_id, _) = build_base_single_page_doc();
    let mut orphan = Dictionary::new();
    orphan.set("Type", Object::Name(b"Page".to_vec()));
    orphan.set("Parent", Object::Reference(pages_id));
    orphan.set(
        "MediaBox",
        Object::Array(vec![0.into(), 0.into(), 595.into(), 842.into()]),
    );
    doc.add_object(Object::Dictionary(orphan));
    save_doc(&mut doc)
}

fn build_pdf_with_indirect_cycle() -> Result<Vec<u8>> {
    let (mut doc, _, _) = build_base_single_page_doc();
    let a_id = doc.new_object_id();
    let b_id = doc.new_object_id();
    let mut a = Dictionary::new();
    a.set("Next", Object::Reference(b_id));
    let mut b = Dictionary::new();
    b.set("Next", Object::Reference(a_id));
    doc.objects.insert(a_id, Object::Dictionary(a));
    doc.objects.insert(b_id, Object::Dictionary(b));
    save_doc(&mut doc)
}

fn build_pdf_with_indirect_depth_20() -> Result<Vec<u8>> {
    let (mut doc, _, _) = build_base_single_page_doc();
    let mut prev = doc.add_object(Object::Dictionary(Dictionary::new()));
    for _ in 0..20 {
        let mut d = Dictionary::new();
        d.set("Child", Object::Reference(prev));
        prev = doc.add_object(Object::Dictionary(d));
    }
    save_doc(&mut doc)
}

fn build_pdf_with_corrupt_flate_stream() -> Result<Vec<u8>> {
    let (mut doc, _, page_id) = build_base_single_page_doc();
    let mut s_dict = Dictionary::new();
    s_dict.set("Filter", Object::Name(b"FlateDecode".to_vec()));
    // Invalid zlib bytes -> `decompressed_content()` fails closed with `StreamDecodeError`.
    let bad_stream_id = doc.add_object(Object::Stream(Stream::new(
        s_dict,
        b"NOT_VALID_ZLIB_BYTES_12345".to_vec(),
    )));
    if let Some(Object::Dictionary(page)) = doc.objects.get_mut(&page_id) {
        page.set("Contents", Object::Reference(bad_stream_id));
    }
    save_doc(&mut doc)
}

fn build_pdf_with_malformed_content_stream() -> Result<Vec<u8>> {
    let (mut doc, _, page_id) = build_base_single_page_doc();
    let bad_id = doc.add_object(Object::Stream(Stream::new(
        Dictionary::new(),
        b"((unterminated_pdf_string_stream".to_vec(),
    )));
    if let Some(Object::Dictionary(page)) = doc.objects.get_mut(&page_id) {
        page.set("Contents", Object::Reference(bad_id));
    }
    save_doc(&mut doc)
}

fn build_pdf_with_image_subtype_contents_stream() -> Result<Vec<u8>> {
    let (mut doc, _, page_id) = build_base_single_page_doc();
    let mut disguised_dict = Dictionary::new();
    disguised_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    let disguised_id = doc.add_object(Object::Stream(Stream::new(
        disguised_dict,
        b"BT (HiddenSecret) Tj ET".to_vec(),
    )));
    if let Some(Object::Dictionary(page)) = doc.objects.get_mut(&page_id) {
        page.set("Contents", Object::Reference(disguised_id));
    }
    save_doc(&mut doc)
}

#[test]
fn p1_indirect_contents_array_and_unexpected_contents_type_are_caught() -> Result<()> {
    // 1. Indirect `/Contents` array referencing a `/Subtype /Image` stream with hidden text ops.
    let (mut doc, _, page_id) = build_base_single_page_doc();
    let mut disguised_dict = Dictionary::new();
    disguised_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    let disguised_id = doc.add_object(Object::Stream(Stream::new(
        disguised_dict,
        b"BT (IndirectHidden) Tj ET".to_vec(),
    )));
    let arr_id = doc.add_object(Object::Array(vec![Object::Reference(disguised_id)]));
    if let Some(Object::Dictionary(page)) = doc.objects.get_mut(&page_id) {
        page.set("Contents", Object::Reference(arr_id));
    }
    let pdf1 = save_doc(&mut doc)?;
    let rep1 = inspect_pdf(&pdf1)?;
    assert!(
        rep1.text_operator_count > 0,
        "indirect /Contents array member marked /Image must be scanned: {rep1:?}"
    );

    // 2. Unexpected `/Contents` value type (e.g. integer) must fail closed with StreamDecodeError.
    let (mut doc2, _, page_id2) = build_base_single_page_doc();
    if let Some(Object::Dictionary(page)) = doc2.objects.get_mut(&page_id2) {
        page.set("Contents", Object::Integer(42));
    }
    let pdf2 = save_doc(&mut doc2)?;
    let rep2 = inspect_pdf(&pdf2)?;
    assert!(
        rep2.threats.contains(&PdfThreat::StreamDecodeError),
        "unexpected /Contents type must flag StreamDecodeError: {rep2:?}"
    );
    Ok(())
}
